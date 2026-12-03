# How to use the Ragger test framework

The suite runs on the Speculos emulator. Commands are given from the repository's root.

## Run the tests on Speculos

Ledger's `ledger-app-dev-tools` image holds the Rust toolchain, `cargo-ledger`, Speculos and a
Python environment for Ragger:

```
docker pull ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest
```

Build the application for the device to test, one of `nanox`, `nanosplus`, `stax`, `flex` and
`apex_p`:

```
docker run --rm -v "$(pwd -P):/app" ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest \
  cargo ledger build nanosplus
```

Then run the suite for that device. Ragger names the devices `nanox`, `nanosp`, `stax`, `flex`
and `apex_p`:

```
docker run --rm -v "$(pwd -P):/app" ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest \
  bash -c "source /opt/venv/bin/activate && pip install -r tests/standalone/requirements.txt \
           && pytest tests/standalone/ --tb=short -v --device nanosp"
```

Ragger looks for a `.git` directory to find the repository's root. In a git worktree `.git` is
a file that points outside the mounted tree, so mount the worktree's entries one by one without
it and create an empty `/app/.git` in the container. `target` is created first, so that it is
mounted too and the build outlives its container. Build and test in one run, so that the binary
tested is the worktree's:

```
mkdir -p target
mounts=(); for entry in * .[!.]*; do [ "$entry" = .git ] || mounts+=(-v "$(pwd -P)/$entry:/app/$entry"); done
docker run --rm "${mounts[@]}" ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest \
  bash -c "mkdir -p /app/.git && cd /app && cargo ledger build nanosplus \
           && source /opt/venv/bin/activate \
           && pip install -r tests/standalone/requirements.txt \
           && pytest tests/standalone/ --tb=short -v --device nanosp"
```

## On a real device

The suite is written for Speculos. It compares screens, drives buttons and touches through the
emulator, and expects the keys of the Speculos seed, which the vectors are signed with. On a real
device, with another seed, the tests that expect a signature, a known key or address, or a
screen that shows one, fail; a test that expects a refusal passes or fails by which check runs
first, since the vectors name the Speculos account as signer; and the reviews wait for a
person.

The `packages_enabled` fixture toggles the Packages setting before a test and again after it. It
expects the setting off and the home screen showing when the test starts, as on a fresh Speculos,
and leaves the setting off again if the test ends on the home screen. On a device where Packages
is already on, it turns it off for the test.

To try a build by hand, load it as the README describes ("Loading on a device"), on a Nano S+,
Stax, Flex or Apex P, and open it. `--backend ledgerwallet` then sends the suite's commands to
it instead of Speculos.

## Available pytest options

Standard useful pytest options
```
    -v              formats the test summary in a readable way
    -s              do not capture what the tests print
    --log-cli-level=INFO  show the log, APDUs included, as the tests run
    -k <expression> only run the tests matching the expression, which is compared with their
                    names, parameters, module and markers: -k test_sign_cmd runs that whole
                    file. For one flow, give its node ID, as docs/GNO.instructions.md shows
    --tb=short      in case of errors, formats the test traceback in a readable way
```

Ragger's options. `pytest tests/standalone --help` lists them all, as the installed version
defines them:
```
    --device <device>   the device to run on: nanox, nanosp, stax, flex or apex_p. Mandatory.
                        On Speculos, all, all_nano and all_eink run several in turn
    --backend <backend> speculos (the default) or ledgerwallet, which requirements.txt installs;
                        ledgercomm needs `pip install "ragger[ledgercomm]"` as well
    --golden_run        on Speculos, save each compared screen as the reference instead of comparing
```
