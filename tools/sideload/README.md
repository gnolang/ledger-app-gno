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
   asks you to confirm before it opens the device, unless it is run with `--yes`. Installing replaces the
   app: the installer first deletes the "Gno.land" app already on the device, then loads the new one. If
   the device is unplugged or the installation fails in between, the old app is gone: reconnect the
   device and run an installer you know works. The app holds no keys, so your accounts are not affected.
   - **Windows**: double-click it. If SmartScreen warns you, click *More info* → *Run anyway*.
   - **macOS**: in Terminal, run `chmod +x ~/Downloads/FILE; xattr -d com.apple.quarantine ~/Downloads/FILE; ~/Downloads/FILE`.
     The second command reports an error if the file was not quarantined, which is harmless.
   - **Linux**: run `chmod +x FILE && ./FILE`.
5. The installer prints an identifier. On the device, allow the manager (the device warns that it is not
   genuine, which is expected for an app installed outside Ledger Live) and check that the identifier it
   shows is the one the installer printed. Confirm the installation if the device asks. If the installer
   reports that the device lacks space, remove an app from the device and run it again.

To remove the app, run the installer with `--uninstall`, or uninstall it from Ledger Live. `--uninstall`
needs an installer that has a build for the connected device, like installing. It deletes the app named
"Gno.land" and prints no identifier to check.

> [!WARNING]
> Only use installers downloaded from this project's official GitHub releases. Installing an app from
> anywhere else can put your funds at risk. The installer never asks for your recovery phrase: never type
> it on a computer.

### Official releases and development builds

| Release name | Built from | Replaced |
| :--- | :--- | :--- |
| `1.2.3` (version number) | An official release tag | Only if a maintainer re-runs jobs of that release's workflow run. Re-running *Build installer* freezes new executables from the app binaries of that run. Re-running only *Publish installers* uploads the executables the run already built again, with their checksums and attestations |
| `Development build: branch main` (tag `build-main`) | A branch, on a maintainer's request | On every new build of that branch |

Development builds are marked as *pre-release*, and the installer shows a warning before installing them.
They may contain unfinished or unreviewed code: only install them on a test device. They are deleted
when their branch is deleted.

An official release is created before its installers are built, so for a few minutes, or until a
maintainer re-runs a failed job, a release can be listed without them.

### Checking the download (optional)

Once a release's installers are published, it lists their checksums in `SHA256SUMS`, and each installer
has a GitHub build provenance attestation, which proves that the file was built by this repository's CI.
Set `installer` to the downloaded file:

```bash
installer=ledger-app-gno-installer-linux-x86_64
gh attestation verify "$installer" --repo gnolang/ledger-app-gno
```

## For developers

| File | Role |
| :--- | :--- |
| `make_bundle.py` | Packages `cargo ledger build` outputs (`<device>/release/<elf>` + `.apdu` + `.sha256`) into a bundle: one `<device>.apdu` per device and a `manifest.json` (target ID, API level, app hash, checksum). It accepts only the four sideloadable targets, each under its own target ID, only complete install scripts of that app and app hashes of 64 lowercase hexadecimal characters, and replaces the output directory only once the whole bundle is built. |
| `ledger_installer.py` | Reads the device's target ID, picks the bundle entry with that ID, checks its script's checksum and that the script is a complete install of the manifest's app, prints the app identifier and replays the script through the ledgerblue secure channel, like `cargo ledger build --load`. The script deletes the installed app by name before it loads the new one. `--uninstall` is a separate path: it needs the same bundle entry for the connected device, then deletes the app by name, without reading the script or printing the identifier. `--yes` skips the prompts on the computer, not those on the device. `--list` prints the app's name and version, whether the bundle is a release or a development build, the ref and commit it was built from and, for each device, its name, API level, SDK version and app hash, without opening a device or checking the scripts. |
| `apdu_script.py` | The check both tools apply to an install script: every line is the hex of one APDU whose length byte matches its data; the first command deletes the app of the expected name and the second creates the new one; then come one or more segments, each a select, one or more loads (which carry the program), a flush and a CRC check; the last command is the commit. |
| `test_make_bundle.py`, `test_ledger_installer.py` | Tests of the bundler and of what the installer checks before it sends anything: `python3 -m unittest discover -s tools/sideload -p "test_*.py"`. They need no device and no dependency. |
| `requirements.txt` | Pinned `ledgerblue` (runtime) and `pyinstaller` (build). |

[`sideload_installer.yml`](../../.github/workflows/sideload_installer.yml) builds the bundle and the four
executables, then publishes them with a `SHA256SUMS` file and build provenance attestations:

| Trigger | Published to |
| :--- | :--- |
| Release tag (called by [`release.yml`](../../.github/workflows/release.yml) with the release binaries) | That GitHub release |
| Manual run (*Actions* → *Build the sideload installer* → *Run workflow*, pick any branch) | Pre-release `build-<branch>` |

Pushing a release tag (`1.2.3`) starts `release.yml`, and so the installer build. Nothing is built on
branch pushes or pull requests.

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
(`cargo ledger build nanosplus`, see the main README; a Nano X build is skipped, whatever its version). The bundler looks under
`target` for each `<device>/release/<elf>` with its `.apdu` and `.sha256` beside it, and bundles the devices
it finds, which must all report the same app name and version. It refuses a build whose target name and
target ID are not those of one of the four devices. `--source-ref` and `--commit` only record where the
build comes from. `--official` records that the bundle is a release and also requires all four devices.
A partial bundle installs and uninstalls only on the devices it holds.

The bundler refuses an `.apdu` script that is not a complete install of the app the ELF names, and the
installer checks the same against the manifest's app name before it opens the secure channel, so a
truncated script or another app's is never sent to a device. The bundler also refuses a `.sha256` that
is not 64 lowercase hexadecimal characters, since that is the identifier the user compares with the
device. The output directory is replaced as a whole, and only when the bundle is complete. It must be
absent, empty, or a bundle that holds nothing but its manifest and the scripts the manifest names;
anything else, a symbolic link included, is refused, also when it becomes so while the bundle is built.
If the replacement is interrupted and the previous bundle cannot be put back, the
bundler prints the path of the hidden directory beside the output that still holds it.

Then, on a machine that can reach the device over USB:

```bash
pip install -r tools/sideload/requirements.txt
python3 tools/sideload/make_bundle.py target build/sideload/bundle   # add --source-ref, --commit or --official as above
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
