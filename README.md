# Ledger Gno.land Application

A Ledger device application that signs [gno.land](https://gno.land) transactions and off-chain
proofs, for Nano X, Nano S+, Stax, Flex and Apex P.

* Derives tm2 accounts on `m/44'/118'/account'/0/index` and shows `g1...` addresses. "Show
  address" on the home screen displays the address at an account and index typed on the device,
  each up to 9,999,999, without a computer. A host can ask for any account and index up to
  2,147,483,647.
* Streams the amino sign doc, so payload size is not bounded by device RAM, and accepts only
  the exact bytes gno produces for the supported message types, and only messages that pass the
  checks gno makes without chain state and without parsing a package's source or its module
  file. `docs/GNO.instructions.md` lists
  them, and the one it applies in part: the non-ASCII characters of a called function's name
  are not classified.
* Clear-signs bank sends, realm calls, package approval and rejection, and the creation and
  revocation of session keys (secp256k1 keys only). A transaction that also holds a package
  message is reviewed whole through the blind-signing flow.
* Signs off-chain proofs of address control, the sign-data document of
  [gnolang/gno#6322](https://github.com/gnolang/gno/pull/6322), showing the requesting origin, the
  purpose and the text, as a message that can never be a transaction. A long text is paged
  through on a Nano and opened in full with "More" on a touch device.
* Package deployment (`m_addpkg`) and scripts (`m_run`) carry source code that cannot be shown on
  a device. They are off by default and, once enabled under Settings > Packages, are signed
  through Ledger's blind-signing flow with a package fingerprint to compare with the one
  [`tools/fingerprint`](tools/fingerprint) prints on a computer. The review also lists, for each package, up to 16
  files, 16 imports and 8 literal addresses found in the code, and says when there are more. The
  same setting gates sessions that could run scripts, which are otherwise reviewed in clear.

Protocol: [`docs/APDU.md`](docs/APDU.md). Chain rules and signing policy:
[`docs/GNO.instructions.md`](docs/GNO.instructions.md).

Host support: gno v1.8.0's gnokey speaks the Cosmos app's protocol and cannot use this app.
[gnolang/gno#6332](https://github.com/gnolang/gno/pull/6332) adds the client for it, and
gnolang/gno#6322 adds `gnokey sign-data`.

Built from [LedgerHQ/app-boilerplate-rust](https://github.com/LedgerHQ/app-boilerplate-rust).

### Links

* 📚 [Developer's documentation](https://developers.ledger.com/docs/device-app/getting-started)<br/>
* 🗣️ [Ledger's Discord server](https://discord.gg/Ledger)

## Development

Clone with the submodule (`git clone --recurse-submodules`). Ledger's
[VS Code extension](https://marketplace.visualstudio.com/items?itemName=LedgerHQ.ledger-dev-tools)
can build, emulate and test the app from the editor. The commands below do the same from a
terminal, with [Docker](https://www.docker.com/products/docker-desktop/) and Ledger's
[ledger-app-dev-tools](https://github.com/LedgerHQ/ledger-app-builder/pkgs/container/ledger-app-builder%2Fledger-app-dev-tools)
image, which holds the Rust toolchain, `cargo-ledger`, Speculos and Ragger:

```shell
docker pull ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest
```

Run every command from the repository's root. The repository is mounted at `/app`, so build
outputs land in `target/` on the host.

### Building

`cargo ledger build` takes the device: one of `nanox`, `nanosplus`, `stax`, `flex`, `apex_p`.

```shell
docker run --rm -v "$(pwd -P):/app" ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest \
  cargo ledger build nanosplus
```

The ELF is `target/nanosplus/release/app-gno`, next to its install script `app-gno.apdu`.
`cargo fmt --check` and `cargo clippy --target nanosplus` run the same way.

### Testing

#### Parser tests on the host

The sign-doc parser (`src/tx`) has no device dependency and is tested on the host, without
Docker, against the payloads of `tests/vectors/sign_docs.json`:

```shell
(cd host-tests && cargo +stable test)
```

Use a stable toolchain: `rust-toolchain.toml` pins the device nightly, which would apply the root
config's `build-std` to the host build and fail.

`tools/vectors` produces the vectors: 18 transactions rendered and signed by gno v1.8.0, and two
sign-data documents that it renders itself and signs with gno, since v1.8.0 cannot render them
(see `docs/GNO.instructions.md`). `(cd tools/vectors && go run . > sign_docs.json.new && mv sign_docs.json.new ../../tests/vectors/sign_docs.json)`
regenerates the file. `(cd tools/fingerprint && go test ./...)` tests the fingerprint command.

#### Fuzzing

`fuzz/` holds [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for the sign-doc parser
(checked against a Go-style JSON re-encoder and for chunking-independent results), the DER signature
conversion and the package source scanner. They run in CI through ClusterFuzzLite. To run one
locally (needs rustup, `cargo install cargo-fuzz`, Python 3, which writes the seed corpus, and
a nightly toolchain installed under the name `nightly`, or named in `FUZZ_TOOLCHAIN`, as in
`FUZZ_TOOLCHAIN=nightly-2026-09-15`):

```shell
./fuzz/run.sh fuzz_parser 300        # target, then seconds (1 to 2147483647, 60 if left out); also fuzz_der, fuzz_source
```

The script builds from a copy outside the repository, because `.cargo/config.toml` configures the
device build. The corpus and any crash inputs are kept in `fuzz/work/`.

#### Ragger functional tests

Functional tests use Ledger's [Ragger](https://github.com/LedgerHQ/ragger) framework on the
Speculos emulator, in `tests/standalone/`. Build the app for a device first, then:

```shell
docker run --rm -v "$(pwd -P):/app" ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest \
  bash -c "source /opt/venv/bin/activate && pip install -r tests/standalone/requirements.txt \
           && pytest tests/standalone/ --tb=short -v --device nanosp"
```

`--device` is one of `nanosp`, `nanox`, `stax`, `flex`, `apex_p`: Ragger says `nanosp` where
`cargo ledger` says `nanosplus`. On Speculos, `all`, `all_nano` and `all_eink` run several
devices in turn, each of which must have been built. `tests/standalone/usage.md` has the other options, and the
procedure for a git worktree, where this command fails because `.git` is not a directory.

#### Emulator

To run the app on [Speculos](https://github.com/LedgerHQ/speculos) by hand, give it the model and
that model's ELF, and publish its ports:

```shell
docker run --rm -ti -v "$(pwd -P):/app" --publish 5001:5001 --publish 9999:9999 \
  ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest \
  speculos --model nanosp --display headless --api-port 5001 --apdu-port 9999 target/nanosplus/release/app-gno
```

The screen and buttons are at `http://localhost:5001`, and APDUs are accepted on port 9999. For
another device change both the model (`nanox`, `stax`, `flex`, `apex_p`) and the ELF path.

### Loading on a device

`cargo ledger build` writes an install script next to the ELF. Run it with
[ledgerblue](https://pypi.org/project/ledgerblue/), on a machine that can reach the device over
USB. On macOS and Windows that means outside Docker:

```shell
pip3 install ledgerblue
python3 -m ledgerblue.runScript --scp --elfFile target/nanosplus/release/app-gno \
  --fileName target/nanosplus/release/app-gno.apdu
```

`--elfFile` gives ledgerblue the device's target ID, which it does not detect by itself. The
device must be connected, unlocked and on its dashboard, with Ledger Live closed, and asks for
confirmation. This works for Nano S+, Stax, Flex and Apex P. Nano X does not accept apps loaded
this way. [`tools/get_target_id.py`](tools/get_target_id.py) prints an ELF's target ID.

The script first deletes any installed "Gno.land" app, then loads the new one. If the device is
unplugged in between, the old app is gone: reconnect and run the script again.

The functional tests expect the Speculos seed and the emulator's navigation. On a real device,
with another seed, the tests that expect a signature, a known key or address, or a screen
that shows one, fail. A test that expects a refusal passes or fails by which check runs first:
the vectors name the Speculos account as signer, so most get `TX_WRONG_SIGNER` instead.

#### For end users: standalone installer

A release can ship ready-to-run installers (Linux, Windows, macOS) that embed the release
binaries and load the app without git, Docker or Python, on the same four devices. See
[`tools/sideload/README.md`](tools/sideload/README.md).

## Branches and releases

- `develop` is the integration branch: pull requests target it, and it is the branch Ledger
  builds for its test providers. The release pull request, from `develop` to `main`, is the
  usual exception; the pull request template allows another target for a good reason, which
  the description should give.
- `main` holds released code. A release merges `develop` into `main` with a merge commit, and a
  tag `x.y.z` on it triggers the release workflow. That is a convention: the workflow builds
  whatever commit the tag names, after that commit's host and functional tests pass. The
  binaries published are a second build of that commit by Ledger's release workflow, not the
  files the tests ran: each build pulls the builder image and the latest `ledger_device_sdk`
  again, so either can differ between the two. Before pushing a tag, check that it equals the
  `version` of `Cargo.toml` at that commit, written `version = "x.y.z"` in double quotes at the
  start of a line, the only form Ledger's workflow reads: the release workflow publishes nothing otherwise,
  and rerunning it does not help. It also refuses to publish while a branch has the same name as
  the tag, since Ledger's release workflow would build that branch. That workflow checks out the
  tag by its name, so a branch created or a tag moved while it runs can still be what it builds
  and publishes: the check made after it only keeps the installers from being attached.
- The version has three numbers from 0 to 255, as `GET_VERSION` reports one byte for each.

## Continuous Integration

The following workflows run in [GitHub Actions](https://github.com/features/actions) on pull
requests and on pushes to `develop` and `main` (and to `master`, which the workflows name and
this repository does not have). CodeQL skips a pull request that changes nothing
but reference screens:

* Ledger's guidelines enforcer, which an app must pass to be listed by Ledger
  ([ledger-app-workflows](https://github.com/LedgerHQ/ledger-app-workflows)). It requires, among
  other things, the latest `ledger_device_sdk` in `Cargo.lock` and the app-builder image's Rust
  toolchain in `rust-toolchain.toml`.
* The build for all five devices in the
  [ledger-app-builder](https://github.com/LedgerHQ/ledger-app-builder) image, then the Ragger
  suite on each (see [tests/](tests/)).
* The host-side parser tests, a check that `tests/vectors/sign_docs.json` is what `tools/vectors`
  writes with the pinned gno (which renders the transactions and signs every payload; the tool
  renders the two proofs), the tests of `tools/fingerprint` against `tests/vectors/fingerprints.json`, the
  fuzz oracles' own tests (`cargo test --lib` in `fuzz/`, in a copy of `src/`, `host-tests/` and
  `fuzz/` side by side outside the tree), and the
  tests of the installer and of its bundle script under `tools/sideload`.
* CodeQL analysis (`security-and-quality` queries) of the Rust sources, workflows and test client.
* ClusterFuzzLite fuzzing of the parser, signature conversion and source scanner: 5 minutes on a
  pull request, 10 on a push, and 5 hours weekly or on demand, followed then by up to 30
  minutes of corpus pruning.
* `cargo audit` of the app's and the host tests' dependencies.
* Lint: Ledger's lint workflow for the Rust sources, Ruff and mypy for the Python test client,
  and a spelling check.

The release and sideload-installer workflows run on a tag or on demand only.
