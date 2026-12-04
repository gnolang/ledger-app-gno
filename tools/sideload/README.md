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
   | Linux (x86-64 with glibc; built on Ubuntu 22.04) | `…-installer-linux-x86_64` |

2. On Linux, install Ledger's udev rules once, before plugging the device in (replug it if it was already
   connected): `wget -q -O - https://raw.githubusercontent.com/LedgerHQ/udev-rules/master/add_udev_rules.sh | sudo bash`.
3. Plug in your Ledger device, unlock it and stay on the dashboard (no app open). **Close Ledger Live** and
   any other wallet software using the device.
4. Run the installer, replacing `FILE` with the downloaded file's name, and follow its instructions. It
   asks you to confirm before it opens the device, unless it is run with `--yes`. Installing replaces the
   app: the installer first deletes the "Gno.land" app already on the device, then loads the new one. If
   the device is unplugged, or the installer stops with an error, reconnect the device and look at its
   dashboard:
   - Gno.land is not there: the old app was deleted and the new one is not installed. Run the installer
     again, or one you know works.
   - Gno.land is there and it is the old version: nothing was done. Run the installer again.
   - Gno.land is there and it is the new version: the installation finished.

   The app's information screen shows its version. Two builds of one version cannot be told apart there;
   if in doubt, run the installer again and compare the identifier as in step 5. Installing deletes the
   app's settings with the app, so the Packages switch is off again afterwards. The app holds no keys, so
   your accounts are not affected.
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

| Release name | Built from | Tag |
| :--- | :--- | :--- |
| `1.2.3` (version number) | An official release tag equal to the `version` in `Cargo.toml` at that commit | `1.2.3` |
| `Development build: branch main` | A branch, on a maintainer's request | `build-main-<run number>-<attempt>` |

Development builds are marked as *pre-release*, and the installer shows a warning before installing them.
They may contain unfinished or unreviewed code: only install them on a test device. Each build of a
branch is its own pre-release, whose notes name the branch and the commit. No workflow replaces or
deletes one: maintainers delete old ones by hand.

An official release is created before its installers are built, so for a few minutes, or until a
maintainer re-runs a failed job, a release can be listed without them. Re-running *Build installer*
freezes new executables from the app binaries of that run. Re-running only *Publish installers* uploads
again the executables the run already built, with their checksums and attestations. It deletes each file
of the release before uploading its replacement, so a failure midway can leave an installer missing or
`SHA256SUMS` out of step: re-run the job until it succeeds. The run's artifacts hold the files. The
job uploads the installers it finds among them and does not count them: if one of the four has
been deleted from the run, re-run *Build installer* for it first. Attaching installers after the
release exists needs a repository whose releases are not immutable.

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
| `make_bundle.py` | Packages `cargo ledger build` outputs (`<device>/release/<elf>` + `.apdu` + `.sha256`) into a bundle: one `<device>.apdu` per device and a `manifest.json` of schema 1 (target ID, API level, app hash, checksum). It accepts only the four sideloadable targets, each under its own target ID, only the app named `Gno.land`, install scripts that pass the checks of `apdu_script.py` and app hashes of 64 lowercase hexadecimal characters. It writes only into an output directory that is absent or empty, and creates each file there without replacing any. |
| `ledger_installer.py` | Refuses a bundle whose manifest names an app other than `Gno.land`, a device whose name and target ID are not one of the four sideloadable pairs, one device twice, an app identifier that is not 64 lowercase hexadecimal characters, or a script not named `<device>.apdu`, before it contacts the device. A manifest or script that cannot be read, or a manifest with a missing or mistyped field, is reported as an error that names the file. Reads the device's target ID, picks the bundle entry with that ID, checks its script against the manifest's checksum and with `apdu_script.py`, prints the app identifier, then opens the secure channel and replays the script through the ledgerblue secure channel, like `cargo ledger build --load`. The script deletes the installed app by name before it loads the new one. `--uninstall` is a separate path: it needs the same bundle entry for the connected device, then deletes the app by name, without reading the script or printing the identifier. `--yes` skips the prompts on the computer, not those on the device. `--list` prints the app's name and version, whether the bundle is a release or a development build, the ref and the full commit it was built from (`unknown commit` when the bundle records none) and, for each device, its name, API level, SDK version and app hash, without opening a device or checking the scripts. |
| `apdu_script.py` | What both tools share: the app name, the table of sideloadable device names and target IDs, the form of the app identifier, and the checks of an install script, listed under [Running it locally](#running-it-locally). |
| `test_make_bundle.py`, `test_ledger_installer.py` | Tests of the bundler and of what the installer checks before it opens the secure channel: `python3 -m unittest discover -s tools/sideload -p "test_*.py"`. They need no device and no dependency. |
| `requirements.txt` | Pinned `ledgerblue` (runtime) and `pyinstaller` (build). |

[`sideload_installer.yml`](../../.github/workflows/sideload_installer.yml) builds the bundle and the four
executables, then publishes them with a `SHA256SUMS` file and build provenance attestations:

| Trigger | Published to |
| :--- | :--- |
| Release tag equal to the `version` in `Cargo.toml` at the tagged commit (called by [`release.yml`](../../.github/workflows/release.yml) with the release binaries) | That GitHub release |
| Manual run (*Actions* → *Build the sideload installer* → *Run workflow*, pick a branch whose name is printable ASCII, at most 248 characters) | A new pre-release tagged `build-<branch>-<run number>-<attempt>` |

Pushing a release tag (`1.2.3`) starts `release.yml`. It publishes the release and builds the installers
only if the tag equals the `version` in `Cargo.toml` at the tagged commit (written
`version = "x.y.z"`, in double quotes at the start of a line, which is the form Ledger's own check
reads). Otherwise its version job
fails, nothing is published and the installer job is skipped, on every re-run: set the version, then tag
the commit that has it. The release workflow also refuses to publish if a branch has the same name as
the tag, or if the tag does not point at the commit the workflow runs on. Nothing is built on branch
pushes or pull requests.

Each manual run publishes its own pre-release, and stops with an error if its tag already exists. A
manual run is refused for anything but a branch, and for a branch whose name is not printable ASCII or
is over 248 characters. Each character of the name outside `A-Za-z0-9._-` becomes `-` in the tag
(`feat/x` gives `build-feat-x-<run number>-<attempt>`). The notes name the branch and the commit.
The tag is created first, at the commit that was built, and the run stops if that name is taken. GitHub
may refuse the workflow's token a tag or a release at a commit that changes workflow files relative to
the default branch: a run on such a branch then builds its installers and fails to publish them. Nothing
removes a development pre-release: delete an old one and its tag on the Releases page, or with
`gh release delete <tag> --cleanup-tag`. A run cancelled between the two steps leaves a tag with no
release, which `gh api -X DELETE repos/<owner>/<repo>/git/refs/tags/<tag>` removes. The tag is longer
than the branch's name by its prefix and numbers: keep a branch that is built this way under 240
characters, since some systems cannot fetch a tag of more than 255.

### Running it locally

Build the app first for each device to include, among `nanosplus`, `stax`, `flex` and `apex_p`
(`cargo ledger build nanosplus`, see the main README). The scripts need Python 3.10 or later; CI runs
them with 3.12. The bundler is supported on Linux and macOS. Elsewhere it stops, when it comes to write the bundle, if
the system cannot create files relative to an open directory. The installer
also runs on Windows: build the bundle on Linux or macOS, copy the whole bundle directory to the Windows
machine, and run or freeze the installer there.

The bundler looks under `target` for each `<device>/release/<file>` where the file has no extension and
is an ELF with the sections `ledger.target`, `ledger.target_id`, `ledger.app_name`,
`ledger.app_version`, `ledger.api_level` and `ledger.sdk_version`. A file with an extension, that is not
an ELF or that lacks one of these sections is skipped without a message, `app-gno.elf` for instance. In
an ELF that has them all, a section over 256 bytes or not valid UTF-8 is refused, with the ELF's path. Of a Nano X ELF only
`ledger.target` is read, and the build is skipped. Each other ELF found needs its `.apdu` and `.sha256`
beside it, must name the app `Gno.land`, which is the app the installer deletes from the device, and
must report the same version as the others.

The manifest names each device as its ELF does, with its target ID, and its script is `<name>.apdu`:

| Device | Name in the manifest | Target ID | Script |
| :--- | :--- | :--- | :--- |
| Nano S Plus | `nanos2` | `0x33100004` | `nanos2.apdu` |
| Stax | `stax` | `0x33200004` | `stax.apdu` |
| Flex | `flex` | `0x33300004` | `flex.apdu` |
| Apex P | `apex_p` | `0x33400004` | `apex_p.apdu` |

`nanosplus` is cargo's name for the Nano S Plus target, and `nanosp` is Ragger's. A build with another
name and target ID pair is refused, as are two builds for one target. A manifest over 1 MiB, the largest
the installer accepts, is refused too.

Both tools print the manifest's texts, so both refuse one that is not in its plain form: the app version
is three numbers from 0 to 255 joined by dots, written without leading zeros; an API level is 1 to 4 digits; an SDK version is 1 to 64
printable ASCII characters; the source ref is 1 to 255 printable ASCII characters; the commit is empty
or 40 lowercase hexadecimal characters; a target ID is 8 lowercase hexadecimal digits, with or without
`0x`. A branch whose name holds other characters cannot be bundled under that name.

`--source-ref` and `--commit` only record where the build comes from.
`--official` records that the bundle is a release and also requires all four devices. A partial bundle
installs and uninstalls only on the devices it holds.

To pass, an `.apdu` script must have all of the following:

- it is at most 4 MiB. The bundler and the installer read one byte more than that, to detect a larger
  file (the built scripts are about 200 KiB);
- every line is one APDU in lowercase hexadecimal, ended by a line feed, with no blank line and no other
  whitespace; it has the header `e0 00 00 00` and a length byte equal to the length of its data, which
  is at most 239 bytes, the most the secure channel can wrap into one APDU;
- the first command deletes the app named `Gno.land`;
- the second creates the app, with operands of 21 bytes;
- then one or more segments follow, each made of:
  - a select, with a 4-byte address;
  - one or more loads, each a 2-byte offset then a chunk that is not empty; the first offset is 0 and
    each next one is where the previous chunk ended;
  - a flush, with no operand;
  - a CRC command: a 2-byte offset, which is 0, a 4-byte length, which equals the total the loads
    carry, and a 2-byte CRC;
- the last command, and no other, is the commit, with no operand.

The number of segments, the bytes loaded and the CRC values are not checked, and neither the script nor
the `.sha256` is compared with the ELF: both are trusted to come from the same `cargo ledger build` as
the ELF beside them. What happens to a script that is not the one built:

- a script changed after the bundle was made no longer matches the manifest's checksum: the installer
  refuses it before it opens the secure channel;
- a script that fails the checks above is refused by the bundler, and by the installer before it opens
  the secure channel;
- a script that passes them but lost a whole segment, or holds altered bytes, with a manifest that
  matches it, is sent. The device is expected to refuse it, after it has deleted the installed app,
  which is then gone until a good installer is run;
- a complete script from another build of Gno.land, with a manifest that matches it, passes and
  installs. This is why the user compares the identifier the device shows with the one the installer
  prints.

The bundler makes these checks when it builds the bundle. The installer first reads the manifest. It
refuses one that is not a regular file, is over 1 MiB (it reads one byte more, to detect that), cannot be decoded or lacks a field, one whose
`schema` is not the integer 1, one for another app, one whose version, source or device texts do not
have the forms given above, one whose device entries are not each one of the
four name and target ID pairs, one that holds a device twice, one with an app identifier that is not 64
lowercase hexadecimal characters, and one where a device's script is not named `<device>.apdu`, so that
an entry cannot point to another device's script. It then asks the device for its identity, in one
exchange, and reads the script for that device: it must be a regular file, not a symbolic link or a
FIFO, and its bytes must have the manifest's checksum and pass the same checks. If one fails, the
installer stops before it opens the secure channel or sends any loader command.

On Linux and macOS the manifest and the script are opened without following a link. On Windows the
installer opens the name, then refuses if the name is a link or no longer designates the file it opened,
as far as Windows reports a file's identity.

The file name and the checksum establish that the installer read the file of that name whose bytes the
manifest covers. They do not establish that it is the script built for that device, which rests on the
trust in the build stated above.

The bundler also requires each `.sha256` to hold exactly 64 lowercase hexadecimal characters and a line
feed, since that is the identifier the user compares with the device. It reads no more of that file
than it takes to tell.

The bundler never replaces or deletes anything, in any case. The output directory must be absent or an
empty directory, and not a symbolic link; otherwise the bundler refuses to run. To rebuild, remove the
old bundle first or give another directory. The path is used as given, so `link/../bundle` names what
the filesystem resolves it to. An absent directory is created; an existing empty one is kept as it is,
with its permissions. The bundler opens the directory once and creates each file in it, under a name
that must not exist yet, with mode 0600 less the umask. The files stay in that directory
even if its path is changed meanwhile; in that case the bundler exits with an error saying that the
bundle was written but its directory is no longer at that path.

The manifest is written last. If a name is taken meanwhile, or writing fails, the bundler stops with an
error that names the file and the directory. A name that was taken is left as it is. A file whose
writing failed after the bundler created it, on a full disk for instance, is new and partial. Nothing is
removed. The bundler does not say what the directory then holds, since another program may have written
there: look at it, and build into a new, empty directory.

Then build the bundle, and run the installer on a machine that can reach the device over USB:

```bash
pip install -r tools/sideload/requirements.txt
python3 tools/sideload/make_bundle.py target build/sideload/bundle   # add --source-ref, --commit or --official as above
python3 tools/sideload/ledger_installer.py --bundle build/sideload/bundle      # add --verbose to log APDUs

# Optional: freeze the installer into one executable in build/sideload/dist/ (use ';' instead of ':' on Windows)
pyinstaller --onefile --name installer --add-data "$PWD/build/sideload/bundle:bundle" \
  --distpath build/sideload/dist --workpath build/sideload/work --specpath build/sideload \
  tools/sideload/ledger_installer.py
```

### Limitations

- The executables carry no publisher's signature, so Windows SmartScreen and macOS Gatekeeper warn
  users before running them. The macOS ones have only the ad-hoc signature PyInstaller adds, and are
  not notarized. Signing them needs an Apple Developer ID and a Windows code-signing certificate.
- An installer only works with the device OS versions its SDK targets. If the device reports an
  incompatible OS, users must update it with Ledger Live and use a newer release.
