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

Ragger looks for a `.git` directory to find the repository's root. In a git worktree, where
`.git` is a file, mount the main checkout or run from it.

## On a real device

The suite is written for Speculos. It compares screens, drives buttons and touches through the
emulator, and expects the keys of the Speculos seed, which the vectors are signed with. On a real
device, with another seed, the signing and key tests fail, and the reviews wait for a person.

Tests that persist a setting restore it: the `packages_enabled` fixture turns Packages on for a
test and off again afterwards, whatever the test did.

To try a build by hand, load it as the README describes ("Loading on a device"), on a Nano S+,
Stax, Flex or Apex P, and open it. `--backend ledgerwallet` then sends the suite's commands to
it instead of Speculos.

## Available pytest options

Standard useful pytest options
```
    -v              formats the test summary in a readable way
    -s              enable logs for successful tests
    -k <testname>   only run the tests that contain <testname> in their names
    --tb=short      in case of errors, formats the test traceback in a readable way
```

Custom pytest options
```
    --device <device>           run the test on the specified device [nanox,nanosp,stax,flex,apex_p,all]. This parameter is mandatory
    --backend <backend>         run the tests against the backend [speculos, ledgercomm, ledgerwallet]. Speculos is the default
    --display                   on Speculos, enables the display of the app screen using QT
    --golden_run                on Speculos, screen comparison functions will save the current screen instead of comparing
    --log_apdu_file <filepath>  log all apdu exchanges to the file in parameter. The previous file content is erased
```
