---
description: "Gno (gno.land / Tendermint2) specifics for the Gno.land Ledger application"
applyTo: "**/*"
---

# Gno.land Application Rules

This app signs transactions for gno.land chains, which run on Tendermint2 (tm2), and off-chain
proofs of address control. The reference implementation is upstream `github.com/gnolang/gno` (not
the `allinbits/gno` fork): `tm2/` for keys, the sign doc, `auth` and `bank`; `gno.land/pkg/sdk/vm`
for the VM messages.

Two pins are authoritative: gno `v1.8.0` (`fc79041`, 2026-11-17) for transactions, which
`tools/vectors/go.mod` names and whose rendering of the vectors CI compares with the file, and
[gnolang/gno#6322](https://github.com/gnolang/gno/pull/6322) at `d5bb152` (2026-12-02) for
"Off-chain proofs". Where this file and the Go code at those pins disagree, the Go code wins and
this file is fixed in the same change. Adopting a later upstream rule means moving the pin,
regenerating the vectors and updating this file together.

## Keys and addresses

- Curve: secp256k1 only.
- Derivation: BIP44 with SLIP-44 coin type `118`. The default path is `m/44'/118'/0'/0/0`
  (`tm2/pkg/crypto/globals.go`). The app derives only `m/44'/118'/account'/0/index`, with the
  account and the index from 0 to 2,147,483,647.
- Public key: 33-byte compressed SEC1.
- Address: `RIPEMD160(SHA256(compressed_pubkey))`, 20 bytes (`tm2/pkg/crypto/secp256k1`).
- Bech32 HRP: `g` for addresses (`g1...`), `gpub` for public keys.
- `GET_PUBLIC_KEY` returns the key and the address without showing anything unless the host asks
  for confirmation (`P1 = 0x01`). Only the confirmed mode tells a host that the user saw the
  address.
- "Show address" on the home screen lets the user check an address without a host: they type an
  account, then an index, on two keypads, and the device shows, under "Verify Gno.land address", the address and path for
  `m/44'/118'/account'/0/index`, then "Address verified" or "Address verification cancelled" for
  the user's choice, and returns home. Back on the index keypad returns to the account keypad, and
  back on the account keypad to the home screen. The keypad itself takes no more than seven
  digits and validates none: an eighth is ignored. Should NBGL ever hand over anything else, the
  flow ends on "Invalid account" or "Invalid address index", and a public key that cannot be computed on "Could
  not derive the address"; each returns home without showing an address. A derivation the
  system refuses, or a hash that fails, ends the app instead (as `docs/APDU.md` describes for a
  host's commands): the user opens it again and types the account and the index anew. None is a host
  status. Each
  keypad takes 1 to 7 digits (up to 9,999,999), because Nano's NBGL keypad keeps the entry in
  8 bytes and displays it as a C string. Larger numbers remain reachable over `GET_PUBLIC_KEY`.
  While the flow is on screen, that last page included, the app answers every command it is given `0x6901`, so no host
  request can replace the address the user asked for with another under the same title. BOLOS
  commands do not reach the app (see "APDU protocol").

## Sign bytes

The signed payload is amino JSON with object keys sorted at every level and no insignificant
whitespace (`GetSignaturePayload` in `tm2/pkg/std/doc.go`):

```json
{"account_number":"7","chain_id":"gnoland1","fee":{"amount":[{"amount":"1000000","denom":"ugnot"}],"gas":"2000000"},"memo":"","msgs":[...],"sequence":"3"}
```

- `uint64`/`int64` values are JSON **strings** holding a decimal. The device takes the canonical form of a number
  that is not negative: digits only, no sign, no leading zero. (amino writes a negative `int64`
  with its sign; no field the device accepts may be negative.) `account_number` and `sequence` are unsigned 64-bit. A transaction's `gas`
  is from 1 to `2^60 - 1` (`maxGasWanted` in `tm2/pkg/std/tx.go`): the ante handler charges gas
  for each byte of a transaction, so zero can never do for a transaction delivered to a running
  chain (genesis, at height zero, runs unmetered). The device checks that it is not zero,
  not that it is enough. `pkg_height` and `expires_at` are from 0 to
  `2^63 - 1`.
- `chain_id` is not empty and, in a transaction, at most 50 bytes (`MaxChainIDLen`).
- `account_number` is checked and signed but not shown. It identifies the account on its chain,
  which the review already names by the signer's address and the chain ID.
- `fee` uses Cosmos's shape (`amount` + `gas`), not tm2's `std.Fee` (`gas_fee` + `gas_wanted`).
  The fee is a single coin, so `amount` holds one coin, of 1 to `2^63 - 1`. Its amount is
  checked when it closes and its denomination when that closes, which is also when the fee is
  counted in the review. A second coin is refused as it
  opens. tm2 writes a zero fee as `[]`, never as `null` or a zero coin, but no transaction can
  have one: the zero coin loses its denomination on the wire and `Tx.ValidateBasic` refuses the
  fee as invalid. The device therefore refuses `[]` in a transaction. Only a sign-data document
  has it.
- Strings are encoded exactly as Go's `encoding/json` encodes them, because gno re-renders the
  sign doc to verify it. The only escapes are:
  - `\"`, `\\`, `\b`, `\t`, `\n`, `\f` and `\r`;
  - `\u00XX`, with lowercase hex digits, for the other characters below U+0020;
  - `\u0026`, `\u003c` and `\u003e` for the ampersand and the two angle brackets;
  - `\u2028` and `\u2029` for the line and paragraph separators.

  Everything else is raw, valid UTF-8 (gno refuses to build a payload over invalid bytes). Any
  other spelling of the same text can never verify, so the device rejects it: a memo with a raw
  ampersand returns `TX_PARSING_FAIL`. The `memo_escapes` vector holds every class.
- Each transaction message carries its amino type URL in `"@type"` (a sign-data document's one
  message has `"type"`, see "Off-chain proofs"). Coins inside messages are tm2 coin
  strings, e.g. `"1000000ugnot"`, not objects. Public keys are amino `Any` objects,
  e.g. `{"@type":"/tm.PubKeySecp256k1","value":"<base64>"}`.
- Because keys are sorted, `sequence` is the last top-level field and, inside a package message,
  `send` comes after `package`. The device cannot review anything until the whole payload has
  arrived (see "Streaming").
- `GetSignaturePayloadLegacy` (tm2 fee shape) still verifies on chain. Supporting it is a
  separate decision. Do not accept it silently.

## Signature

- ECDSA secp256k1 over `SHA-256(sign_bytes)`, not the Keccak-256 the boilerplate used, with
  the deterministic nonce of RFC 6979 (SHA-256), as gno's own signer: for the same payload and the same key, the device's signature
  equals gno's byte for byte.
- Return a 64-byte `R || S` signature with low-S. tm2 rejects any other length, and both of its
  verifiers reject high-S. Do not return DER.
- The host puts the signature in the transaction with the signing path's compressed public key,
  which `GET_PUBLIC_KEY` returns. A transaction broadcast to a running chain is refused when its signature comes
  without its key, even for an account whose key is on chain. The signature is the account's
  own, so its `SessionAddr` is left out: gno refuses a transaction that encodes the zero
  address there.

## Messages

Every type that can be decoded from a transaction (amino-registered in a `package.go`):

| `@type` | Source | Fields | Policy |
| --- | --- | --- | --- |
| `/bank.MsgSend` | `tm2/pkg/sdk/bank/msgs.go` | `from_address`, `to_address`, `amount` | Clear sign |
| `/vm.m_call` | `gno.land/pkg/sdk/vm/msgs.go` | `caller`, `send`, `max_deposit`, `pkg_path`, `func`, `args` | Clear sign |
| `/vm.m_enable_pkg` | `gno.land/pkg/sdk/vm/msgs.go` | `approver`, `pkg_path`, `pkg_hash`, `pkg_height` | Clear sign |
| `/vm.m_reject_pkg` | `gno.land/pkg/sdk/vm/msgs.go` | `sender`, `pkg_path` | Clear sign |
| `/auth.m_create_session` | `tm2/pkg/sdk/auth/msgs.go` | `creator`, `session_key`, `expires_at`, `allow_paths`, `spend_limit`, `spend_period` | Clear sign, with warnings; setting-gated when it allows `vm/run` or `*` |
| `/auth.m_revoke_session` | `tm2/pkg/sdk/auth/msgs.go` | `creator`, `session_key` | Clear sign |
| `/auth.m_revoke_all_sessions` | `tm2/pkg/sdk/auth/msgs.go` | `creator` | Clear sign |
| `/vm.m_addpkg` | `gno.land/pkg/sdk/vm/msgs.go` | `creator`, `package`, `send`, `max_deposit` | Fingerprint and highlights, setting-gated |
| `/vm.m_run` | `gno.land/pkg/sdk/vm/msgs.go` | `caller`, `send`, `max_deposit`, `max_send`, `package` | Fingerprint and highlights, setting-gated |

A transaction holds 1 to 8 messages (the 8 is the device's limit).

### What the device checks

The device aims to sign only what a chain could execute as shown. Short of the chain's state it
cannot be sure: a one-gas transaction and a package of exactly the size limit pass its checks
and are refused when submitted to any running chain through its mempool. Beyond the exact bytes, it applies
the checks gno makes on a message without chain state and without parsing a package's source
or its module file
(`src/tx/rules.rs`):

- each message's `ValidateBasic`;
- of `Tx.ValidateBasic`, what a sign doc holds: the gas limit and the fee. Signatures are not
  part of it;
- two bounds that hold for a transaction delivered to a running chain, whatever its
  parameters: a gas limit above zero, and a
  path of at most 256 bytes for a deployment and for the package an `m_call`, an `m_enable_pkg`
  or an `m_reject_pkg` names (the path in a session's call entry is not limited this way);
- one bound on what a mempool can admit: packages whose files, decoded, are no larger than
  the largest transaction a chain's mempool can be set to admit;
- tm2's `MemPackage.ValidateBasic`, and of the GnoVM's `ValidateMemPackageAny` the rules about a
  package's name, path and file names;
- the VM keeper's checks of a deployment's path, files and coins;
- the session rules of the auth handler and of `gno.land/pkg/gnoland/allow_paths.go`.

One of those checks is applied in part: a function name's non-ASCII characters are not
classified, as letters or by case (see `m_call` below). And like gno, the device does not check
that a session key is a point of the curve.

The device does not apply what needs chain state or a parser of Go or of TOML: balances, existing
accounts and sessions, the block time, the chain's domain, policies and parameters, anything
about a package's source, down to the `package` clause of each file, and the contents of its
`gnomod.toml`, which gno parses and can refuse (a malformed file, a `replace` directive). A signature the device gives can
still be refused by the chain for those reasons.

- `bank.MsgMultiSend` has a handler but is **not** amino-registered, so no transaction can carry
  it. It is rejected like any other unknown `@type`.
- Unknown `@type`s, unknown keys, duplicate keys and keys out of order are rejected. The bytes
  must be exactly what the chain will verify.
- Fields tagged `omitempty` (`m_call.args`; `m_run.max_send`; `m_create_session.spend_limit`,
  `spend_period`; a package's `type`) may be absent. Absent and present-but-empty are different
  signed bytes: the device accepts what amino emits for an empty value, which is no field, and rejects the
  other form. (A package's `type` is narrower still, see "Package fields": amino can write one
  with an empty value, which the device refuses.)
  `m_create_session.allow_paths` is also `omitempty`, but gno refuses a session without it, so
  the device requires it.
- Each message's signer field (`from_address`, `caller`, `creator`, `approver`, `sender`) must
  equal the address derived on the device, since this app only signs for its own account.
  Transactions that combine several signers are therefore refused.
- Coin strings must be valid tm2 `Coins`: each coin an amount from 1 to `2^63 - 1` followed by its
  denom, coins separated by `,`, denoms in strictly ascending order (so no duplicates). gno
  takes at most 256 coins in one string; the device's 512-byte limit on a value allows 102 at
  most. A denom is
  3 to 274 bytes (`MaxDenomLength`): a lowercase letter or `/`, then lowercase letters, digits and
  `_ . : / -`. `ugnot` amounts are shown as GNOT (1 GNOT = 1,000,000 ugnot) using integer
  arithmetic only, with no more decimals than the amount needs and no decimal point for a whole
  number: `1000ugnot` is `0.001 GNOT` and `2000000ugnot` is `2 GNOT`. Other denoms keep their amount and name, with a space between, and coins are
  separated by a comma and a space: `12foo,3xyz` is shown as `12 foo, 3 xyz`.
- `MsgSend`: `amount` is not empty, and `to_address` is a lowercase `g1` address with a valid
  bech32 checksum other than the all-zero address. gno writes no other spelling, so an
  uppercase one or one with a bech32m checksum is refused here, and in a signer field is a
  wrong signer.
- `m_call`: `pkg_path` is a realm path as gno's `IsRealmPath` defines it and not an internal one
  (`IsInternalPath`, which like the device looks only at the first `/internal` in the path, and
  takes it for an element when `/` or the end follows). A realm path is `domain.tld/r/name[/name...]`: a domain of one or more
  labels of 1 to 63 lowercase letters, digits and `-`, none starting or ending with `-`, a
  top-level domain of 2 to 63 lowercase letters (lowercase and the top-level domain's length
  are the package path grammar's; the shape of a label is that of the chain's own domain, under
  which a package lives and which gno's `ASCIIDomain` checks),
  and names that start with a lowercase letter and continue in lowercase letters and digits, with
  single `_` or `-` only between two of them. With more than one name it does not end in `_test`.
  The path is one a deployment can have put a realm at (see "Package fields"): at most 256
  bytes, not ending in `_test`, `_filetest` or `/filetests`, and ending in a valid package name
  or in one followed by a single version. `func` is a Go identifier, not
  a keyword, and exported: it starts with an uppercase letter, which the VM requires of a
  function called from outside its package. Its ASCII characters are checked exactly; non-ASCII
  ones are let through, since the device carries no Unicode tables, and the chain refuses those
  that are not letters or digits, or a first one that is not uppercase. `send` is credited to
  the realm called. When `send` is not empty, gno undoes the whole call if nothing it runs takes notice of the coins
  sent with it (reading them, or using the banker they came through), which the device cannot foresee. Each of `args` is shown under "Arg N", escaped like every other
  value and never interpreted. A call alone in a transaction without a memo can show 48 of them:
  the review's 58 fields less the transaction's five and the call's other five. A memo or
  another message leaves fewer, and the review's byte limit applies as well.
- `max_deposit` (`m_call`, `m_addpkg`, `m_run`) is either empty, shown as "Chain default", or a
  single positive `ugnot` coin. This is narrower than gno, by design. When a message executes,
  gno reads only the `ugnot` amount of whatever coins it is given and uses the chain's
  `DefaultDeposit` when that is zero, so any other value would display a cap the chain does not
  enforce. A chain that parks a deployment for approval refuses a non-empty value without `ugnot`,
  and records the cap for the later approval: the value given, or the `DefaultDeposit` of the
  time of submission when it is empty.
- `max_send` (`m_run` only) caps the coins the script may send out of the caller's account over
  the whole run. Absent, the chain refuses every such send in a live transaction, shown as "None
  (cannot send your coins)". gno lifts the cap in one case only: a run without `max_send` replayed
  from a past chain's history, at a block height above zero. Present, it is a valid, non-empty coin set, shown in full. The cap is on the account's own coins: a script can still make a realm it calls pay out of that realm's coins.
- `m_enable_pkg` and `m_reject_pkg`: of the path, gno's `ValidateBasic` only asks that it is not
  empty. The device asks for a path an `m_addpkg` may have (see "Package fields"), since only a
  deployment parks a package for approval.
- `m_enable_pkg` alone has `pkg_hash` and `pkg_height`; in an `m_reject_pkg` they are unknown
  keys. `pkg_hash` is exactly 64 lowercase hex characters and is shown in full: it is the
  `PackageContentHash` the approver is vouching for. `pkg_height` is shown as the block of the submission. `0` pins none: gno then approves
  whatever submission has the hash, so the device warns and shows "Any block (not pinned)". For
  an approval delivered to a running chain, gno requires the parked package to have that hash
  and, for a height other than zero, to have been submitted in that block. The hash covers the
  source and not the submission's own terms, such as its `max_deposit`, and a height names a
  block, in which a submitter can have replaced one submission by another. At genesis, which
  includes the replay of a past chain's history, gno compares neither.

### Sessions

`m_create_session` hands a second key authority over this account.

- **Key.** `session_key` is a `/tm.PubKeySecp256k1` of 33 bytes starting `02` or `03`, in standard
  base64, in `m_create_session` and `m_revoke_session` alike. It is shown as its `g1` address.
  gno also takes other key types, such as Ed25519, and for this type any 33 bytes: the device
  refuses the other types and a first byte other than `02` or `03`, which no compressed key has. Like gno, the device
  does not check that the bytes are a point of the curve. It refuses the account's own key in both messages. gno
  refuses to create a session whose key's address is an existing account's, and the signer's
  account exists, so no such session can be created or be there to revoke.
- **Allow-paths.** gno requires 1 to 8 entries, each one of `*`, `vm/run`, `vm/exec`,
  `vm/exec:<path>`, `bank/send` and `bank/multisend`. The path of a call entry is not empty and
  does not end in `/`. gno matches such an entry against the realm at that path **and every
  realm below it**, so the device shows it followed by " and realms below it". The other entries
  are shown as written.
- **Warnings.** A warning field follows the message's type, before its other fields, for `*` ("Session may send coins,
  call any realm and run scripts"), for `vm/run` ("Session may run any script as you"), for
  `expires_at` = `0` ("Session never expires", with the expiry shown as "Never"), and for a spend
  limit without a period ("Spend limit never resets").
- **What `*` covers.** gno never lets a session sign auth messages, `m_addpkg`, `m_enable_pkg` or
  `m_reject_pkg`, so `*` is every other message. A session allowed `vm/run` or `*` can run
  arbitrary scripts as this account, where the chain's own `run_submitters` list, if it has one,
  admits the account. Signing such a session needs the Packages setting, like `m_run` itself,
  but its review is a clear one, not the blind-signing flow, unless the same transaction also
  holds a package message.
- **Expiry.** `expires_at` is shown as a UTC date. The chain, which knows the time, also requires
  a non-zero expiry to be later than the block's time and at most 126,144,000 seconds (1,460
  days, `MaxSessionDuration`) after it. The device has no clock and shows any date.
- **Chain-side limits.** The chain also refuses a 17th session for one account
  (`MaxSessionsPerAccount`), a session key the account already has, and a key whose address is
  another existing account's.
- **Spending.** `spend_limit`, when present, is a valid non-empty coin set. Absent, it is shown
  as "None (cannot spend your coins)": gno counts gas fees against the limit, so such a session cannot pay
  a fee either. How gno draws on a limit (fees, coins sent, storage deposits, and what it checks
  before a transaction runs) is the chain's accounting, in `tm2/pkg/sdk/auth` and the VM keeper:
  the device shows the limit and does not model its use. The limit is on the account's own coins: a session allowed to call a realm can
  still make that realm pay out of the realm's coins. `spend_period`, when present, is from 1 to 2,592,000 seconds (30 days,
  `MaxSpendPeriod`). Absent with a limit, the limit is a lifetime one, shown as "Lifetime (never
  resets)". Absent without a limit, nothing is shown for it. Present, it is shown in seconds
  ("60 seconds"), with a limit or without one.
- **Reach.** The device manages the sessions of its own account. It cannot act as another
  account's session key, since every message it signs names its own address as signer.

## Package-carrying messages (`m_addpkg`, `m_run`)

The `package` field is a whole `std.MemPackage`: `name`, `path` and `files[]` of `{name, body}`,
often tens or hundreds of KiB of Gno source. It cannot fit in RAM or on a screen. Signing it
works like this:

1. **Streaming.** The host streams the sign bytes in chunks. The device runs an incremental,
   strict JSON parser (`src/tx`) and feeds every byte into a running SHA-256, which becomes the
   signing digest. Only the summary fields below are kept in RAM, never the payload.
2. **Package fields.** As tm2's `MemPackage.ValidateBasic`, the GnoVM's `ValidateMemPackageAny`
   and the VM keeper require:
   - `name` matches `[a-z][a-z0-9_]+`, so it has at least two characters, is at most 256
     bytes, and is not a Go keyword, which no file's `package` clause could declare.
   - `path`, for `m_addpkg`, is at most 256 bytes and is a realm path (`domain.tld/r/...`, in the
     grammar `m_call` gives; an internal path, which a call may not name, is a valid one to
     deploy, approve or reject) or a pure package path, the same with `p` for `r`. It does not end in
     `_test` or `_filetest`, and its last element is not `filetests`. The package's name is the last element of the path, or the one
     before it when the last is a version (`v0`, `v1`, `v2`...); a path that ends in two versions
     is refused. For `m_run` the path is empty or exactly `gno.land/e/<caller>/run`. The chain
     replaces both with `<its own domain>/e/<caller>/run`, so both are shown as
     "(assigned by chain)".
   - `files` holds at least one file. Each name is at most 256 bytes and matches gno's
     `reFileName`: a stem all in lowercase or all in uppercase (with digits, `_` and `-`), then
     one or more extensions of lowercase letters, digits and `_`. It ends in `.gno`, `.toml` or
     `.md`, or is one of `LICENSE`, `license`, `LICENCE` and `licence`, or one of `license.txt`,
     `licence.txt` and `gno.mod` with its stem all in lowercase or all in uppercase
     (`LICENSE.txt`, never `LICENSE.TXT` or `License.txt`). An `m_addpkg` has a file named exactly
     `gnomod.toml` and none named `gno.mod`, which gno has deprecated and refuses in a
     deployment. The module file is at most 4096 bytes: `gnomod.toml`, or in an `m_run` without
     one, `gno.mod`; next to a `gnomod.toml` gno does not read an `m_run`'s `gno.mod`, whatever
     its size. A larger one returns `TX_PARSING_FAIL` when its name closes, or for `gno.mod`
     when the package closes. For an `m_run` the chain then writes its own `gnomod.toml`, with
     the assigned path, adding it or replacing the one submitted: the fingerprint covers the
     files as submitted. Names are in strictly ascending byte order, and no two differ by case alone.
     To check the latter in bounded memory the device remembers, by 8 bytes of a hash each (two
     names that happened to share them would be refused, where gno compares the names), at most 16 names that hold an
     uppercase letter, and refuses a package with more.
   - At least one file is one the chain executes: a `.gno` file other than `*_test.gno` and
     `*_filetest.gno`. An `m_run` package holds no test file at all.
   - An `m_addpkg` for a pure package has an empty `send`: such a package could never spend the
     coins, and gno refuses them.
   - `type`, when present, is `{"@type":"/gno.MemPackageType","value":...}` with the value
     `MPUserAll` or `MPUserProd`. This is the device's rule, narrower than gno's: gno accepts any
     value of that type, then ignores it and sets its own. The two are what gno's own tools
     send. `info` is refused, as gno refuses it.
3. **Package fingerprint.** While streaming, the device computes
   `SHA-256(for each file: u32be(len(name)) | name | SHA-256(body))` over the decoded files.
   Each body is hashed on its own because amino sorts `body` before `name`. This is **not** gno's
   `PackageContentHash`, the `pkg_hash` of an approval, which rewrites `gnomod.toml` before
   hashing (it sets the module to the deployment path, empties the `[addpkg]` section and
   writes the file in gno's own form) and so needs a TOML parser, sorts the files by name, and frames each differently: the
   SHA-256 of, for each file, `<len(name)>:<name><len(body)>:<body>` with the lengths in decimal.
   `docs/APDU.md` is the normative definition.
4. **Review screens.** After the blind-signing warning and the transaction's sequence and
   signer, the message shows: its type; a warning, "Script acts as your account. Max send
   limits transfers from your account" for `m_run` and "Chain may charge a submission fee not shown here" for `m_addpkg`;
   any warning about lists cut short; the package path and name; the imports and the addresses in
   code (see "Highlights"); the file count; the first 16 files, each with its size, then "and N
   more" if there are more; the source size, which is the decoded bytes of this package's file bodies, without their names; the fingerprint, in full hex; `send`, under
   "Send" for `m_addpkg` and "Send to self" for `m_run`, either reading "None" when it is empty; for `m_run`, `max_send`; and
   `max_deposit`. The transaction's memo (if any), fee, gas limit and chain ID close the review.
5. **Highlights** (`src/tx/source.rs`). While hashing each body, a single-pass Go tokenizer
   collects what an attacker would have to change to redirect funds or reach other realms:
   - the import paths, as written between the quotes (escapes shown, not decoded; aliases
     dropped);
   - the literal `g1` addresses with a valid checksum that stand as a whole word in code or in
     a string literal, not in comments. A word is a run of ASCII letters, digits and `_`. In
     code, where Go's identifiers may hold letters of any script, non-ASCII bytes belong to the
     word too; in a string literal they end it, so an address between typographic quotes or
     dashes is found, and so is one beside an escape such as `\x20` or `\n`, which is read
     as the one character it stands for. All-uppercase bech32 is accepted by the chain, so it is matched too and
     shown lowercase. So is an address spelt with a bech32m checksum, which gno's decoder also
     takes: it is shown in the bech32 spelling gno writes. The signer's own address is marked "(you)".

   Both lists are distinct values in order of first appearance, cut at 16 imports and 8
   addresses with a warning when there are more. Only files the chain executes count: `.gno`
   files other than `*_test.gno` and `*_filetest.gno`. An import path over 128 bytes in such a
   file refuses the transaction, when the file's name closes. A body's findings are held until
   its name arrives, because the name follows the body. "None" / "None found" is shown when a list is empty, so the user can
   tell the scan ran.

   Highlights only catch an unadapted attack. An attacker who knows about them can assemble an
   address at run time (concatenation, byte slices, arithmetic on its characters) or reach a realm through one
   that is already imported. The fingerprint stays the authoritative check, and the docs and
   the review must never present highlights as a substitute for it.
6. **What signing authorizes.** Both messages make the chain run code with this account as its
   origin. What follows describes a transaction delivered to a running chain; genesis and the
   replay of a past chain's history have branches of their own. `m_run` executes at once as the
   caller. `m_addpkg` runs the package's `init()` with
   the creator as origin caller: at once on a chain that deploys on submission, and on a chain
   that parks submissions for approval, later, when an approver signs `m_enable_pkg` for it.
   Signing `m_enable_pkg` therefore runs the creator's `init()`, as the creator, and the
   creator pays the storage deposit then, up to the cap recorded at submission, or up to the
   chain's default of that moment for a parked package that records none. Neither `send`
   nor `max_send` bounds what the code does in realms as this account. What the amounts mean:
   - `send` of an `m_addpkg` moves to the package's address on a chain that deploys on
     submission. A chain that parks submissions refuses a deployment with a non-empty `send`.
   - A chain that parks submissions may also take a submission charge from the creator, set by
     the chain's `inert_submission_charge` parameter and paid whether or not the package is
     ever approved. No field of the message states or caps it, and the device cannot know it,
     hence the warning on every `m_addpkg`. gno itself caps the parameter at
     1,000,000,000,000 ugnot (1,000,000 GNOT), and takes nothing when the parameter is empty. A chain
     that names no collector pays the charge to an address gno derives.
   - `send` of an `m_run` goes from the caller to the caller: the script sees it as the coins
     sent with the call, and nothing leaves the account. The caller must still hold the amount.
   - `max_send` bounds the coins an `m_run` script moves out of the account.
7. **Gate.** A transaction that holds an `m_addpkg` or `m_run` message, or an `m_create_session`
   that allows `vm/run` or `*`, is refused with `PACKAGE_TX_DISABLED` unless the "Packages"
   setting is on (`Review::runs_code`). The device shows "Enable Packages in Settings", then
   answers and returns home. `m_call` and `m_enable_pkg` also make the chain run code,
   and do not need the setting: what they run is on chain already, or named by its hash. The setting is
   read when the last chunk arrives, so one turned off while a payload streams refuses it then,
   and the session closes. NVM
   starts zeroed, so the setting is off until the user enables it. When it is on, a transaction
   that holds a package message is reviewed, whole, through the SDK's blind-signing flow
   (`NbglReview::blind`), which warns first; any other transaction is reviewed in clear.
   The setting's title and its description, "Allow code and script sessions", must each fit one
   line of a Nano screen: a wider title renders an empty page, and a wider description moves
   the switch.
8. **Host verification.** A fingerprint is only useful if the user can compare it with one
   computed somewhere the attacker doesn't control. `tools/fingerprint` prints it from the
   transaction file gnokey writes, or from the sign bytes:
   `(cd tools/fingerprint && go run . /path/to/tx.json)`. It reads the files exactly as the
   transaction holds them, which is what the device hashes. gnokey itself does not print this
   fingerprint. `docs/APDU.md` describes the command's input, output and failures.

## Off-chain proofs (sign-data)

A service that needs to know an address belongs to its visitor hands out a text, its challenge,
and asks for a signature over it. [gnolang/gno#6322](https://github.com/gnolang/gno/pull/6322)
specifies that signature in `docs/resources/sign-data.md`, builds and verifies it in
`tm2/pkg/std/signdata.go`, and adds `gnokey sign-data` and `gnokey verify-data`. None of it is in
gno v1.8.0. The signed bytes are a sign doc with every field fixed but the chain ID and its one
message:

```json
{"account_number":"0","chain_id":"gnoland1","fee":{"amount":[],"gas":"0"},"memo":"","msgs":[{"type":"sign/MsgSignData","value":{"data":"<text>","origin":"<origin>","purpose":"<purpose>","signer":"g1..."}}],"sequence":"0"}
```

- **It can never be a transaction.** The message is written `{"type", "value"}`, and amino writes
  every transaction message as `{"@type": ...}`, so no transaction's sign bytes equal a proof's.
  The device keeps both directions apart: `type` is accepted only with the value
  `sign/MsgSignData`, `@type` never names it, and a proof is its one message and nothing else. A
  document that mixes a proof with any other message, or repeats it, is refused.
- **Everything else is fixed.** `account_number`, `sequence` and `gas` are `"0"`, the fee is `[]`
  and the memo is empty. Any other value is refused, never shown. The usual rules for sign bytes
  apply unchanged: sorted keys, no whitespace, Go's string escaping. `chain_id` is not empty; the
  50-byte limit of a transaction's does not apply.
- **It goes through `SIGN_TX`.** gno gave the document a sign doc's root keys so that a device
  which signs transactions signs a proof the same way. The device tells the two apart by the
  message, so the host needs no other command and cannot ask for one review and get the other.
- **`signer`** must be the device's own address, like every transaction's signer field.
- **`data`** is the text the user reads: non-empty UTF-8 with no control character other than the
  line feed, and neither U+2028 nor U+2029 (JSON encoders disagree on those). It is at most 512
  bytes, the device's limit for a displayed value. A longer one returns `TX_TOO_LARGE`, since a
  proof must be over words the device can show in full.
- **`origin`** names the requesting service, in the spelling gno accepts, so that a web origin
  has one spelling. Two different origins can still resemble each other (`wallet1.example` and
  `walletl.example`): the device shows the origin as given and does not judge it. It is at most 256 bytes and reads
  `scheme://host` or `scheme://host:port`, with nothing after:
  - the scheme is a lowercase letter followed by lowercase letters, digits, `+`, `-` or `.`;
  - the host is a DNS name of labels of 1 to 63 lowercase letters, digits or `-`, none starting
    or ending with `-` (an internationalized name in its `xn--` form); or an IPv4 address of
    four decimal numbers from 0 to 255 without leading zeros; or an IPv6 address in brackets, in
    lowercase hex in its shortest form (RFC 5952), without a zone, a dotted tail or the
    IPv4-mapped prefix. A name whose last label is a number, in decimal or `0x` hex, must be
    such an IPv4 address, and a last label of `0x` alone counts as a number, so `https://a.0x`
    is refused;
  - the port is a decimal from 1 to 65535 without leading zeros, and is refused when it is the
    default of its scheme: 80 for `http` and `ws`, 443 for `https` and `wss`. Other schemes have
    no default here.

  For a web page this is what a browser gives as `location.origin`, where that fits this
  grammar. A browser also writes origins it refuses: `https://example.org:0`, with port 0, and
  `https://example.org.`, with the root's trailing dot. A wallet that forwards a browser's
  origin gets `TX_PARSING_FAIL` for those, and for a host name with an underscore. The reverse also holds: the grammar accepts names no browser
  gives, such as `https://xn--a`, whose label is not a valid internationalized one. It checks
  the origin against this grammar first. For schemes other than the four above it is gno's
  grammar, not a browser's, and a default port is not known to it: `ftp://example.org` and
  `ftp://example.org:21` are both accepted, as is `com.example.game://callback`. Anything else is refused, not rewritten: `https://gno.land/`, `https://Gno.land` and
  `https://gno.land:443` are all invalid.
- **`purpose`** names the use, such as `auth/SignIn`: 1 to 64 ASCII letters, digits, `.`, `_`,
  `/` or `-`, so it cannot reshape the screen.
- **The device cannot know who is asking.** The spec makes the wallet take the origin from the
  requester, never from the request. A device only sees what the host sends, so the origin it
  shows is the host's claim. What the user approves is a proof for that origin, purpose and
  chain.
- **What a verifier must do.** A valid signature only says that some key signed this document.
  A service calls gno's `std.VerifySignDataProof`, or does all of what it does. The proof's
  `signed` document may arrive in any JSON rendering (key order, spacing, escapes), so the
  verifier sorts its keys and compacts it, rebuilds the canonical bytes from the five values it
  holds, and requires the two to be equal. It refuses a key repeated in any object of the
  proof, its envelope included, counting keys that differ only by case as the same, as Go's
  JSON reader does. Sorting and compacting mean decoding every value and writing it again as
  gno's `SortJSON` does, so that `"\u0061"` and `"a"` come out alike. The key is a
  `/tm.PubKeySecp256k1` of 33 bytes and no other type, and the signature 64 bytes with a low S.
  The verifier checks the signature over the canonical bytes under that key, and checks that
  the key's address is the document's `signer`. A
  service that compares the `signer` text alone accepts a proof signed by any key. It then
  checks what the function returns: that the chain ID, origin and purpose are its own, that the
  signer is the address it expects, and that the text is a challenge it issued, has not expired
  and has not been used. The challenge is fresh and unpredictable, and the service marks it
  used in one atomic step keyed by the challenge, never by the proof's bytes, which have many
  renderings. A service that checks the signature alone accepts proofs made for
  another service. The device's own check of `signer` protects the proofs this device signs;
  a service receives proofs from any signer.

The review is a message review ("Review message to sign on Gno.land", "Sign message on
Gno.land?", then "Message signed", or "Message rejected" when the user refuses or the signature
fails), never a
transaction review. It shows, in order: "Type" ("Off-chain proof"), "Origin",
"Purpose", "Chain ID", "Signer" and "Message", the text. There is no sequence, fee, gas or memo to
show, because they are fixed. The text always comes last, where a long one is paged through without pushing the other fields away. On a Nano the review pages through all of it before the approval. On Stax, Flex and Apex P the review page shows the start of a long text and a "More" button that opens the rest: the whole text is available before the approval, and NBGL does not make the user open it. Its line feeds are
shown as `\n`. As in every displayed value, a backslash is shown as `\\` and each non-ASCII byte as
`\xNN`, so a right-to-left override is shown and never acts. So is a space the screen would not
let the user count: the first or last of a line, or one that follows another. The text
`a  b ` and a line feed, then ` c`, is shown as `a \x20b\x20\n\x20c`. The Packages
setting does not apply.

The device returns the same 64-byte signature as for a transaction. Building the proof around it
is the host's work, with the public key and the signature nested under `signature`:

```json
{"signed": {...the document...}, "signature": {"pubKey": {"typeUrl": "/tm.PubKeySecp256k1", "value": "<base64 key>"}, "signature": "<base64 signature>"}}
```

## APDU protocol

This app defines its own protocol (CLA `0xE0`), specified in `docs/APDU.md`, and does **not** copy
ledger-cosmos's Zondax protocol (CLA `0x55`). gno v1.8.0's gnokey reaches Ledger through
`ledger-cosmos-go` (`tm2/pkg/crypto/internal/ledger`) and cannot talk to this app. The client for
it is [gnolang/gno#6332](https://github.com/gnolang/gno/pull/6332). Keep `docs/APDU.md`, the
`Instruction` enum and `AppSW` in `src/main.rs`, and
`tests/application_client/gno_command_sender.py` in sync; `test_status_words.py` checks the
status words.

A signing session ends with its last chunk. Any command the app refuses with a status other
than `0x6901`, a wrong CLA included, and any other app instruction closes it, so the app checks the CLA itself rather than
through `Comm::set_expected_cla`, which would answer before the app could react. What the SDK
answers on its own never reaches the app and leaves a session as it is: a frame it refuses, a
command sent while another waits for the user or while a status page is up (`0x6901`), and the
BOLOS request for the app's name and version, like any BOLOS instruction but quit. The BOLOS quit command exits the app, as does a certificate command the system fails on in a way the SDK does not know, and the
session with it. During "Show address" a command does reach the app, which answers it `0x6901`
and leaves the session as it is. The app exits if it cannot deliver its own reply; the SDK
sends its own answers without that check.

## Limits

The payload is not bounded by the device's memory. What is bounded, in `src/tx/mod.rs`, is what
has to be kept for the review:

- 512 decoded bytes per string value (`TX_TOO_LARGE` beyond). File names are limited to 256
  bytes, as gno limits them. File bodies are streamed: each chunk of the payload goes to the payload's hash as it
  came, and the bytes of a body it decodes to go to the file's hash and the source scanner, and
  are counted, never kept. Only a module file's size
  is limited (4096 bytes).
- 8,257,536 decoded bytes of file names and bodies over all the packages of a transaction
  (`TX_TOO_LARGE` at the byte beyond). This is `MaxBlockDataBytesLimit` less
  `MaxBlockOverheadBytes`, the most a chain can set as the size of an encoded transaction its
  mempool admits, which holds these bytes as they are. Packages over it could never be submitted
  to a chain through its mempool (a block's own size limit is checked for the block, not for
  each transaction);
  packages under it by less than the rest of the encoded transaction takes are still too large,
  since the mempool measures the whole transaction. The
  sign bytes can be several times longer, where JSON escapes the source, and stay far below any
  length the device's SHA-256 could not hash.
- 3072 bytes of review. Each field costs its label, its value as displayed (escapes included)
  and 2 bytes. A value of non-ASCII text displays four characters per byte, as does each space
  shown as `\x20`: the first and last of a value, or of a line of a proof's text, and one that
  follows another.
- 58 fields and 8 messages.
- 128 bytes per import path in executed source, 16 file names with an uppercase letter.
- JSON nested 8 levels deep and keys of 32 bytes, which no accepted document exceeds
  (`TX_PARSING_FAIL` beyond).

Exceeding a review limit returns `TX_TOO_LARGE`. Values are never truncated, the text of an
off-chain proof included. Text whose length the payload sets is charged **before** its
displayed form is rendered or kept for the review, including what is kept aside until the
payload ends: the memo, fee, gas,
chain ID and the package's file names, imports and addresses. A hostile payload therefore hits
`TX_TOO_LARGE` instead of exhausting the heap. Text of a fixed, small size (a date, a period, an
address the device derives, the fingerprint, a warning) is rendered first and charged as it is
added. The source scanner holds one file's findings, at most 16 imports and 8
addresses, until that file's name arrives and they are charged. Before the charge a value sits
only in bounded scratch space, of fixed sizes: among it one string of at most 512 bytes, the
scanner's own (that one file's findings, an import path being read of 129 bytes at most, and a
word of 41 bytes), two copies of a file name of at most 256 bytes, and the canonical form of an
IPv6 origin. Long values stay fully
reviewable: Nano devices page through them, and Stax/Flex/Apex open them in full with "More".

The review limits come from Nano X. NBGL copies the review again (C strings plus per-field
descriptors) while showing it, and Nano X cannot raise its heap above 16 KiB without starving its
stack, so the signing session is also boxed and freed before the review is shown. The other
devices get a 24 KiB heap (`.cargo/config.toml`). `test_sign_review_near_memory_limit` signs a
review of 58 fields and 3060 bytes on every device, and `host-tests/tests/rules.rs` lands on each
limit exactly, but for the length of an import path, the depth of the JSON and the length of
a key, which `host-tests/tests/parser.rs` does. Ledger's build always takes the latest `ledger_device_sdk`, so rerun the device
test after an SDK bump: the heap a field needs has changed between SDK versions.

Package lists are the one place where the review shows fewer items than exist: for each
package, at most 16 imports, 8 addresses and 16 file names. A transaction with several packages
shows that many for each, within the review's own limits. Refusing larger packages would make them undeployable,
and the lists are a summary next to the fingerprint, not the thing being approved. The overflow
is always announced: a warning for imports and addresses, and an "and N more" entry for files.

## Screens

The Ragger reference snapshots (`tests/standalone/snapshots/`) double as the picture of each flow.
They are regenerated in place, for one device at a time, with
`pytest tests/standalone --device stax --golden_run` in the container
`tests/standalone/usage.md` describes, so the images below always match the tests. A test's node ID in place
of the directory, such as `'tests/standalone/test_sign_cmd.py::test_sign_clear[stax-send_memo]'`,
limits the run to one flow. Stax unless noted; Nano X, Flex and Apex P are under the same test names.

### Home and settings

The home screen with its "Show address" button, app info and the Packages setting (off by
default).

<p><img src="../tests/standalone/snapshots/stax/test_app_mainmenu/00000.png" width="96" alt="test_app_mainmenu 0"> <img src="../tests/standalone/snapshots/stax/test_app_mainmenu/00001.png" width="96" alt="test_app_mainmenu 1"> <img src="../tests/standalone/snapshots/stax/test_app_mainmenu/00002.png" width="96" alt="test_app_mainmenu 2"> <img src="../tests/standalone/snapshots/stax/test_app_mainmenu/00003.png" width="96" alt="test_app_mainmenu 3"></p>

### Verify address

`GET_PUBLIC_KEY` with display: the `g1` address for `m/44'/118'/0'/0/0`.

<p><img src="../tests/standalone/snapshots/stax/test_get_public_key_confirm_accepted/00000.png" width="96" alt="test_get_public_key_confirm_accepted 0"> <img src="../tests/standalone/snapshots/stax/test_get_public_key_confirm_accepted/00001.png" width="96" alt="test_get_public_key_confirm_accepted 1"> <img src="../tests/standalone/snapshots/stax/test_get_public_key_confirm_accepted/00002.png" width="96" alt="test_get_public_key_confirm_accepted 2"> <img src="../tests/standalone/snapshots/stax/test_get_public_key_confirm_accepted/00003.png" width="96" alt="test_get_public_key_confirm_accepted 3"></p>

### Show address

"Show address" on the home screen: the account keypad, the index keypad, then the address and path, and the page that closes the flow ("Keys and addresses" has the whole procedure).

<p><img src="../tests/standalone/snapshots/stax/test_show_address_accepted/keypad/00001.png" width="96" alt="test_show_address_accepted keypad 1"> <img src="../tests/standalone/snapshots/stax/test_show_address_accepted/keypad/00002.png" width="96" alt="test_show_address_accepted keypad 2"> <img src="../tests/standalone/snapshots/stax/test_show_address_accepted/keypad/00004.png" width="96" alt="test_show_address_accepted keypad 4"> <img src="../tests/standalone/snapshots/stax/test_show_address_accepted/00000.png" width="96" alt="test_show_address_accepted 0"> <img src="../tests/standalone/snapshots/stax/test_show_address_accepted/00001.png" width="96" alt="test_show_address_accepted 1"> <img src="../tests/standalone/snapshots/stax/test_show_address_accepted/00002.png" width="96" alt="test_show_address_accepted 2"></p>

### Send

`/bank.MsgSend`: after the title page, the sequence and the signing account, then the type ("Send"), recipient, amount in GNOT, fee, gas and chain ID. The sequence and the signer are the first two fields of every transaction review.

<p><img src="../tests/standalone/snapshots/stax/test_sign_clear_send/00000.png" width="96" alt="test_sign_clear_send 0"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_send/00001.png" width="96" alt="test_sign_clear_send 1"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_send/00002.png" width="96" alt="test_sign_clear_send 2"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_send/00003.png" width="96" alt="test_sign_clear_send 3"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_send/00004.png" width="96" alt="test_sign_clear_send 4"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_send/00005.png" width="96" alt="test_sign_clear_send 5"></p>

### Send with memo

A memo that is not empty is shown before the fee.

<p><img src="../tests/standalone/snapshots/stax/test_sign_clear_send_memo/00000.png" width="96" alt="test_sign_clear_send_memo 0"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_send_memo/00001.png" width="96" alt="test_sign_clear_send_memo 1"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_send_memo/00002.png" width="96" alt="test_sign_clear_send_memo 2"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_send_memo/00003.png" width="96" alt="test_sign_clear_send_memo 3"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_send_memo/00004.png" width="96" alt="test_sign_clear_send_memo 4"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_send_memo/00005.png" width="96" alt="test_sign_clear_send_memo 5"></p>

### Escaped memo

Control characters, non-ASCII text and backslashes are shown as `\xNN` and `\\`, so no two different values are shown as the same text.

<p><img src="../tests/standalone/snapshots/stax/test_sign_clear_memo_escapes/00000.png" width="96" alt="test_sign_clear_memo_escapes 0"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_memo_escapes/00001.png" width="96" alt="test_sign_clear_memo_escapes 1"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_memo_escapes/00002.png" width="96" alt="test_sign_clear_memo_escapes 2"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_memo_escapes/00003.png" width="96" alt="test_sign_clear_memo_escapes 3"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_memo_escapes/00004.png" width="96" alt="test_sign_clear_memo_escapes 4"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_memo_escapes/00005.png" width="96" alt="test_sign_clear_memo_escapes 5"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_memo_escapes/00006.png" width="96" alt="test_sign_clear_memo_escapes 6"></p>

### Realm call

`/vm.m_call`: realm, function and every argument, each escaped like any other value, then what is sent with the call ("None" when `send` is empty) and the deposit cap ("Chain default" when `max_deposit` is empty).

<p><img src="../tests/standalone/snapshots/stax/test_sign_clear_call/00000.png" width="96" alt="test_sign_clear_call 0"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_call/00001.png" width="96" alt="test_sign_clear_call 1"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_call/00002.png" width="96" alt="test_sign_clear_call 2"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_call/00003.png" width="96" alt="test_sign_clear_call 3"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_call/00004.png" width="96" alt="test_sign_clear_call 4"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_call/00005.png" width="96" alt="test_sign_clear_call 5"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_call/00006.png" width="96" alt="test_sign_clear_call 6"></p>

### Two messages

After the sequence and the signer, each message is labelled "Message N" and followed by its own fields; the memo, if any, the fee, the gas limit and the chain ID close the review.

<p><img src="../tests/standalone/snapshots/stax/test_sign_clear_two_msgs/00000.png" width="96" alt="test_sign_clear_two_msgs 0"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_two_msgs/00001.png" width="96" alt="test_sign_clear_two_msgs 1"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_two_msgs/00002.png" width="96" alt="test_sign_clear_two_msgs 2"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_two_msgs/00003.png" width="96" alt="test_sign_clear_two_msgs 3"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_two_msgs/00004.png" width="96" alt="test_sign_clear_two_msgs 4"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_two_msgs/00005.png" width="96" alt="test_sign_clear_two_msgs 5"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_two_msgs/00006.png" width="96" alt="test_sign_clear_two_msgs 6"></p>

### Approve package

`/vm.m_enable_pkg`: package, full `pkg_hash` and the submission height.

<p><img src="../tests/standalone/snapshots/stax/test_sign_clear_enable_pkg/00000.png" width="96" alt="test_sign_clear_enable_pkg 0"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_enable_pkg/00001.png" width="96" alt="test_sign_clear_enable_pkg 1"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_enable_pkg/00002.png" width="96" alt="test_sign_clear_enable_pkg 2"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_enable_pkg/00003.png" width="96" alt="test_sign_clear_enable_pkg 3"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_enable_pkg/00004.png" width="96" alt="test_sign_clear_enable_pkg 4"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_enable_pkg/00005.png" width="96" alt="test_sign_clear_enable_pkg 5"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_enable_pkg/00006.png" width="96" alt="test_sign_clear_enable_pkg 6"></p>

### Reject package

`/vm.m_reject_pkg`: it deletes the submission parked at the path, leaves a package already live
there as it is, and refunds no submission charge. A running chain takes it from an approver, from
the submitter, or from the owner of the live package at that path.

<p><img src="../tests/standalone/snapshots/stax/test_sign_clear_reject_pkg/00000.png" width="96" alt="test_sign_clear_reject_pkg 0"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_reject_pkg/00001.png" width="96" alt="test_sign_clear_reject_pkg 1"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_reject_pkg/00002.png" width="96" alt="test_sign_clear_reject_pkg 2"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_reject_pkg/00003.png" width="96" alt="test_sign_clear_reject_pkg 3"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_reject_pkg/00004.png" width="96" alt="test_sign_clear_reject_pkg 4"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_reject_pkg/00005.png" width="96" alt="test_sign_clear_reject_pkg 5"></p>

### Create session

`/auth.m_create_session`: session key as a `g1` address, allowed paths (a call entry with the realms below it), expiry, spend limit and period.

<p><img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session/00000.png" width="96" alt="test_sign_clear_create_session 0"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session/00001.png" width="96" alt="test_sign_clear_create_session 1"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session/00002.png" width="96" alt="test_sign_clear_create_session 2"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session/00003.png" width="96" alt="test_sign_clear_create_session 3"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session/00004.png" width="96" alt="test_sign_clear_create_session 4"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session/00005.png" width="96" alt="test_sign_clear_create_session 5"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session/00006.png" width="96" alt="test_sign_clear_create_session 6"></p>

### Create session allowed to run scripts

A session allowed `vm/run` gets a warning and needs the Packages setting.

<p><img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session_run/00000.png" width="96" alt="test_sign_clear_create_session_run 0"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session_run/00001.png" width="96" alt="test_sign_clear_create_session_run 1"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session_run/00002.png" width="96" alt="test_sign_clear_create_session_run 2"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session_run/00003.png" width="96" alt="test_sign_clear_create_session_run 3"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session_run/00004.png" width="96" alt="test_sign_clear_create_session_run 4"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session_run/00005.png" width="96" alt="test_sign_clear_create_session_run 5"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session_run/00006.png" width="96" alt="test_sign_clear_create_session_run 6"></p>

### Create session (risky settings)

Warnings for `*` allow-paths (which include scripts, so the Packages setting is needed) and no expiry; an absent spend limit shows as "None (cannot spend your coins)".

<p><img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session_minimal/00000.png" width="96" alt="test_sign_clear_create_session_minimal 0"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session_minimal/00001.png" width="96" alt="test_sign_clear_create_session_minimal 1"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session_minimal/00002.png" width="96" alt="test_sign_clear_create_session_minimal 2"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session_minimal/00003.png" width="96" alt="test_sign_clear_create_session_minimal 3"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session_minimal/00004.png" width="96" alt="test_sign_clear_create_session_minimal 4"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session_minimal/00005.png" width="96" alt="test_sign_clear_create_session_minimal 5"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_create_session_minimal/00006.png" width="96" alt="test_sign_clear_create_session_minimal 6"></p>

### Revoke session

`/auth.m_revoke_session`.

<p><img src="../tests/standalone/snapshots/stax/test_sign_clear_revoke_session/00000.png" width="96" alt="test_sign_clear_revoke_session 0"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_revoke_session/00001.png" width="96" alt="test_sign_clear_revoke_session 1"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_revoke_session/00002.png" width="96" alt="test_sign_clear_revoke_session 2"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_revoke_session/00003.png" width="96" alt="test_sign_clear_revoke_session 3"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_revoke_session/00004.png" width="96" alt="test_sign_clear_revoke_session 4"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_revoke_session/00005.png" width="96" alt="test_sign_clear_revoke_session 5"></p>

### Revoke all sessions

`/auth.m_revoke_all_sessions`.

<p><img src="../tests/standalone/snapshots/stax/test_sign_clear_revoke_all_sessions/00000.png" width="96" alt="test_sign_clear_revoke_all_sessions 0"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_revoke_all_sessions/00001.png" width="96" alt="test_sign_clear_revoke_all_sessions 1"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_revoke_all_sessions/00002.png" width="96" alt="test_sign_clear_revoke_all_sessions 2"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_revoke_all_sessions/00003.png" width="96" alt="test_sign_clear_revoke_all_sessions 3"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_revoke_all_sessions/00004.png" width="96" alt="test_sign_clear_revoke_all_sessions 4"> <img src="../tests/standalone/snapshots/stax/test_sign_clear_revoke_all_sessions/00005.png" width="96" alt="test_sign_clear_revoke_all_sessions 5"></p>

### Deploy package

`/vm.m_addpkg` with Packages enabled: the blind-signing warning, the warning about a submission fee, then imports, literal addresses (the signer marked "(you)"), files, size and fingerprint. The README, comment and test-file address in this package are correctly left out.

<p><img src="../tests/standalone/snapshots/stax/test_sign_package_addpkg_highlights/warning/00000.png" width="96" alt="test_sign_package_addpkg_highlights 0"> <img src="../tests/standalone/snapshots/stax/test_sign_package_addpkg_highlights/00000.png" width="96" alt="test_sign_package_addpkg_highlights 1"> <img src="../tests/standalone/snapshots/stax/test_sign_package_addpkg_highlights/00001.png" width="96" alt="test_sign_package_addpkg_highlights 2"> <img src="../tests/standalone/snapshots/stax/test_sign_package_addpkg_highlights/00002.png" width="96" alt="test_sign_package_addpkg_highlights 3"> <img src="../tests/standalone/snapshots/stax/test_sign_package_addpkg_highlights/00003.png" width="96" alt="test_sign_package_addpkg_highlights 4"> <img src="../tests/standalone/snapshots/stax/test_sign_package_addpkg_highlights/00004.png" width="96" alt="test_sign_package_addpkg_highlights 5"> <img src="../tests/standalone/snapshots/stax/test_sign_package_addpkg_highlights/00005.png" width="96" alt="test_sign_package_addpkg_highlights 6"> <img src="../tests/standalone/snapshots/stax/test_sign_package_addpkg_highlights/00006.png" width="96" alt="test_sign_package_addpkg_highlights 7"> <img src="../tests/standalone/snapshots/stax/test_sign_package_addpkg_highlights/00007.png" width="96" alt="test_sign_package_addpkg_highlights 8"> <img src="../tests/standalone/snapshots/stax/test_sign_package_addpkg_highlights/00008.png" width="96" alt="test_sign_package_addpkg_highlights 9"> <img src="../tests/standalone/snapshots/stax/test_sign_package_addpkg_highlights/00009.png" width="96" alt="test_sign_package_addpkg_highlights 10"></p>

### Run script

`/vm.m_run`: the warning "Script acts as your account. Max send limits transfers from your account", "(assigned by chain)" for the path, what the run sends to its own account and what the script may send out of it.

<p><img src="../tests/standalone/snapshots/stax/test_sign_package_run/warning/00000.png" width="96" alt="test_sign_package_run 0"> <img src="../tests/standalone/snapshots/stax/test_sign_package_run/00000.png" width="96" alt="test_sign_package_run 1"> <img src="../tests/standalone/snapshots/stax/test_sign_package_run/00001.png" width="96" alt="test_sign_package_run 2"> <img src="../tests/standalone/snapshots/stax/test_sign_package_run/00002.png" width="96" alt="test_sign_package_run 3"> <img src="../tests/standalone/snapshots/stax/test_sign_package_run/00003.png" width="96" alt="test_sign_package_run 4"> <img src="../tests/standalone/snapshots/stax/test_sign_package_run/00004.png" width="96" alt="test_sign_package_run 5"> <img src="../tests/standalone/snapshots/stax/test_sign_package_run/00005.png" width="96" alt="test_sign_package_run 6"> <img src="../tests/standalone/snapshots/stax/test_sign_package_run/00006.png" width="96" alt="test_sign_package_run 7"> <img src="../tests/standalone/snapshots/stax/test_sign_package_run/00007.png" width="96" alt="test_sign_package_run 8"></p>

### Off-chain proof

A sign-data document, reviewed as a message: the type, the requesting origin, the purpose, the chain ID, the signer and the text.

<p><img src="../tests/standalone/snapshots/stax/test_sign_data/00000.png" width="96" alt="test_sign_data 0"> <img src="../tests/standalone/snapshots/stax/test_sign_data/00001.png" width="96" alt="test_sign_data 1"> <img src="../tests/standalone/snapshots/stax/test_sign_data/00002.png" width="96" alt="test_sign_data 2"> <img src="../tests/standalone/snapshots/stax/test_sign_data/00003.png" width="96" alt="test_sign_data 3"> <img src="../tests/standalone/snapshots/stax/test_sign_data/00004.png" width="96" alt="test_sign_data 4"></p>

### Off-chain proof with escaped text

Line feeds are shown as `\n`, a backslash as `\\` and non-ASCII bytes as `\xNN`, so the right-to-left override that ends this text is shown and does not act.

<p><img src="../tests/standalone/snapshots/stax/test_sign_data_escapes/00000.png" width="96" alt="test_sign_data_escapes 0"> <img src="../tests/standalone/snapshots/stax/test_sign_data_escapes/00001.png" width="96" alt="test_sign_data_escapes 1"> <img src="../tests/standalone/snapshots/stax/test_sign_data_escapes/00002.png" width="96" alt="test_sign_data_escapes 2"> <img src="../tests/standalone/snapshots/stax/test_sign_data_escapes/00003.png" width="96" alt="test_sign_data_escapes 3"> <img src="../tests/standalone/snapshots/stax/test_sign_data_escapes/00004.png" width="96" alt="test_sign_data_escapes 4"></p>

### Send on Nano S+

The same send on a button device, one field per page.

<p><img src="../tests/standalone/snapshots/nanosp/test_sign_clear_send/00000.png" width="160" alt="test_sign_clear_send 0"> <img src="../tests/standalone/snapshots/nanosp/test_sign_clear_send/00001.png" width="160" alt="test_sign_clear_send 1"> <img src="../tests/standalone/snapshots/nanosp/test_sign_clear_send/00002.png" width="160" alt="test_sign_clear_send 2"> <img src="../tests/standalone/snapshots/nanosp/test_sign_clear_send/00003.png" width="160" alt="test_sign_clear_send 3"> <img src="../tests/standalone/snapshots/nanosp/test_sign_clear_send/00004.png" width="160" alt="test_sign_clear_send 4"> <img src="../tests/standalone/snapshots/nanosp/test_sign_clear_send/00005.png" width="160" alt="test_sign_clear_send 5"> <img src="../tests/standalone/snapshots/nanosp/test_sign_clear_send/00006.png" width="160" alt="test_sign_clear_send 6"> <img src="../tests/standalone/snapshots/nanosp/test_sign_clear_send/00007.png" width="160" alt="test_sign_clear_send 7"> <img src="../tests/standalone/snapshots/nanosp/test_sign_clear_send/00008.png" width="160" alt="test_sign_clear_send 8"> <img src="../tests/standalone/snapshots/nanosp/test_sign_clear_send/00009.png" width="160" alt="test_sign_clear_send 9"></p>

## Test vectors

`tools/vectors` writes `tests/vectors/sign_docs.json`, with the gno pinned in its `go.mod`
(v1.8.0) and the Speculos seed. It holds 20 payloads, each with gno's signature over it:

- 18 transactions, which gno renders: at least one for each of the nine message types, and the
  variants the tests need (a memo, escapes, two messages, risky sessions, a package at the
  review's limits, a run with and without `max_send`).
- 2 off-chain proofs (`sign_data`, `sign_data_escapes`). The pinned gno has no
  `std.SignDataPayload`, so `tools/vectors` renders them itself and refuses to run unless its
  rendering equals a payload `@cosmjs/amino` signed for gnolang/gno#6322. Once the pinned gno has
  the function, call it instead.

It also holds the key and address gno derives at the default path and at three others, and the
address of the key the session vectors delegate to, so that tests compare the device with gno and
not with itself. `tests/vectors/fingerprints.json` holds the package fingerprint of the five
vectors that carry a package; the parser and `tools/fingerprint` are both tested against it.

The file drives `host-tests` (the parser, on the host) and the Ragger tests. For a vector, the
Ragger tests check that the device's signature equals gno's byte for byte. For a payload a test
builds from a vector, they check that the signature verifies under the device's key.
`host-tests/tests/signdata.rs` also replays the three payloads gno's own `signdata_test.go` pins,
and its origin, data and purpose tables. When moving the pin, regenerate the file and review the
diff: a changed payload means `src/tx/schema.rs` and `src/tx/rules.rs` may need updating.

## Out of scope

- Swap/Exchange integration: GNOT is not listed in Ledger's Exchange app, and the boilerplate's
  swap support has been removed.
