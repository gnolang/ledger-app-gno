# Standalone Functional Tests

This directory contains the **standalone functional test suite** for the Ledger application.
The tests start with the application already running, on its home screen: CI hands Ragger the
compiled binary, and nothing here launches it from the device's dashboard.

These tests are written using:

- [pytest](https://docs.pytest.org/en/stable/) — Python testing framework
- [Ragger](https://github.com/LedgerHQ/ragger) — Ledger's open-source testing library for simulating device interactions

---

## Purpose

The standalone test suite checks that:

- The home screen, its settings and "Show address" behave as expected
- The commands (`GET_VERSION`, `GET_APP_NAME`, `GET_PUBLIC_KEY`, `SIGN_TX`) function properly
- Reviews show what is signed, and approval and rejection both work
- Errors are reported with the status words of `docs/APDU.md`

---

## Directory Structure

```text
standalone/
├── conftest.py              # Pulls in Ragger's fixtures
├── test_*.py                # Functional test cases
├── snapshots/               # Reference screens, per device and test
├── snapshots-tmp/           # Screens of the last run (not tracked in git)
├── requirements.txt         # Python dependencies
└── usage.md                 # How to run the suite
```

Helpers shared by the tests are in `../application_client/`: `utils.py` loads the vectors and
verifies signatures, and `navigation.py` drives the settings and the keypads.
