# Sideload installer

A standalone executable that installs this app on a Ledger device over USB. End users don't need git,
Docker, Rust or Python: the release binaries are embedded in the executable.

## For end users

Supported devices: **Nano S Plus, Stax, Flex, Apex P**. Nano X does not allow installing apps outside
Ledger Live.

1. Open the project's GitHub **Releases** page, pick the version to install (see
   [Official releases and development builds](#official-releases-and-development-builds)) and download the
   installer for your computer:

   | Computer | File |
   | :--- | :--- |
   | Windows | `…-installer-windows-x86_64.exe` |
   | macOS (Apple Silicon: M1, M2…) | `…-installer-macos-arm64` |
   | macOS (Intel) | `…-installer-macos-x86_64` |
   | Linux | `…-installer-linux-x86_64` |

2. On Linux, install Ledger's udev rules once, before plugging the device in (replug it if it was already
   connected): `wget -q -O - https://raw.githubusercontent.com/LedgerHQ/udev-rules/master/add_udev_rules.sh | sudo bash`.
3. Plug in your Ledger device, unlock it and stay on the dashboard (no app open). **Close Ledger Live** and
   any other wallet software using the device.
4. Run the installer, replacing `FILE` with the downloaded file's name, and follow its instructions. It
   asks you to confirm before it opens the device.
   - **Windows**: double-click it. If SmartScreen warns you, click *More info* → *Run anyway*.
   - **macOS**: in Terminal, run `chmod +x ~/Downloads/FILE; xattr -d com.apple.quarantine ~/Downloads/FILE; ~/Downloads/FILE`.
     The second command reports an error if the file was not quarantined, which is harmless.
   - **Linux**: run `chmod +x FILE && ./FILE`.
5. The installer prints an identifier. On the device, allow the manager (the device warns that it is not
   genuine, which is expected for an app installed outside Ledger Live) and check that the identifier it
   shows is the one the installer printed. Confirm the installation if the device asks. If the installer
   reports that the device lacks space, remove an app from the device and run it again.

To remove the app, run the installer with `--uninstall`, or uninstall it from Ledger Live.

> [!WARNING]
> Only use installers downloaded from this project's official GitHub releases. Installing an app from
> anywhere else can put your funds at risk. The installer never asks for your recovery phrase: never type
> it on a computer.

### Official releases and development builds

| Release name | Built from | Replaced |
| :--- | :--- | :--- |
| `1.2.3` (version number) | An official release tag | Only if a maintainer re-runs that release's publishing job, which rebuilds them from the same tag |
| `Development build: branch main` (tag `build-main`) | A branch, on a maintainer's request | On every new build of that branch |

Development builds are marked as *pre-release*, and the installer shows a warning before installing them.
They may contain unfinished or unreviewed code: only install them on a test device. They are deleted
when their branch is deleted.

An official release is created before its installers are built, so for a few minutes, or until a
maintainer re-runs a failed job, a release can be listed without them.

### Checking the download (optional)

Each release lists the installers' checksums in `SHA256SUMS` and has a GitHub build provenance
attestation, which proves that the file was built by this repository's CI:

```bash
gh attestation verify <file> --repo <owner>/<repo>
```

## For developers

| File | Role |
| :--- | :--- |
| `make_bundle.py` | Packages `cargo ledger build` outputs (`<device>/release/<elf>` + `.apdu` + `.sha256`) into a bundle: one `<device>.apdu` per device and a `manifest.json` (target ID, API level, app hash, checksum). |
| `ledger_installer.py` | Reads the device's target ID, picks the matching script, checks its checksum and replays it through the ledgerblue secure channel, like `cargo ledger build --load`. |
| `requirements.txt` | Pinned `ledgerblue` (runtime) and `pyinstaller` (build). |

[`sideload_installer.yml`](../../.github/workflows/sideload_installer.yml) builds the bundle and the four
executables, then publishes them with a `SHA256SUMS` file and build provenance attestations:

| Trigger | Published to |
| :--- | :--- |
| Release tag (called by [`release.yml`](../../.github/workflows/release.yml) with the release binaries) | That GitHub release |
| Manual run (*Actions* → *Build the sideload installer* → *Run workflow*, pick any branch) | Pre-release `build-<branch>` |

Nothing is built automatically on pushes or pull requests.

Characters outside `A-Za-z0-9._-` in branch names become `-` in tag names, so two branches that differ only
by those characters share the same pre-release, and deleting either branch deletes it.
[`sideload_cleanup.yml`](../../.github/workflows/sideload_cleanup.yml) deletes a pre-release and its tag
when its branch is deleted.

A manual run is meant for a branch. The workflow does not check, when it publishes, that the branch still
exists or still points at the commit it built: of two runs for one branch, the one that finishes last is the
one published, and a run that finishes after its branch was deleted publishes a pre-release that nothing
removes. Run it on a tag and it labels the build as a branch's, and no cleanup follows. Maintainers start
these runs by hand, one at a time.

### Running it locally

Build the app first for each device to include, among `nanosplus`, `stax`, `flex` and `apex_p`
(`cargo ledger build nanosplus`, see the main README; a Nano X build is skipped). The bundler looks under
`target` for each `<device>/release/<elf>` with its `.apdu` and `.sha256` beside it, and bundles the devices
it finds, which must all report the same app name and version. Then, on a machine that can reach the device
over USB:

```bash
pip install -r tools/sideload/requirements.txt
python3 tools/sideload/make_bundle.py target build/sideload/bundle   # --source-ref/--commit/--official describe the build
python3 tools/sideload/ledger_installer.py --bundle build/sideload/bundle      # add --verbose to log APDUs

# Optional: freeze into a single executable in build/sideload/dist/ (use ';' instead of ':' on Windows)
pyinstaller --onefile --name installer --add-data "$PWD/build/sideload/bundle:bundle" \
  --distpath build/sideload/dist --workpath build/sideload/work --specpath build/sideload \
  tools/sideload/ledger_installer.py
```

### Limitations

- The executables are not code-signed, so Windows SmartScreen and macOS Gatekeeper warn users before
  running them. Signing them needs an Apple Developer ID and a Windows code-signing certificate.
- An installer only works with the device OS versions its SDK targets. If the device reports an
  incompatible OS, users must update it with Ledger Live and use a newer release.
