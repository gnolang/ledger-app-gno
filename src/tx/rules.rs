//! The stateless rules gno applies to message fields before it executes them:
//! `ValidateBasic` of each message and of `std.MemPackage`, the checks the VM
//! keeper and `ValidateMemPackageAny` make on a package's path and file names,
//! and the session allow-path grammar. A payload that breaks one can never be
//! executed, so the device refuses it instead of showing an operation that
//! will not happen.
//!
//! Each function mirrors one upstream check, named in its comment. The rules
//! gno applies only with chain state or by parsing source are out of reach
//! here and are not mirrored.

use super::Error;

/// `tm2/pkg/std/memfile.go`: `fileNameLimit`, `pkgNameLimit`, `PkgPathLimit`.
pub const MAX_NAME_LEN: usize = 256;
/// `tm2/pkg/bft/types/params.go`: `MaxBlockDataBytesLimit` less
/// `MaxBlockOverheadBytes`, the most a chain can set as the size of a
/// transaction its mempool admits.
pub const MAX_TX_LEN: u64 = (8 << 20) - (128 << 10);
/// `tm2/pkg/std/coin.go`: `MaxDenomLength`.
pub const MAX_DENOM_LEN: usize = 274;
/// `tm2/pkg/std/tx.go`: `maxGasWanted`.
pub const MAX_GAS: u64 = (1 << 60) - 1;
/// `tm2/pkg/bft/types/genesis.go`: `MaxChainIDLen`.
pub const MAX_CHAIN_ID_LEN: usize = 50;
/// `tm2/pkg/std/account.go`: `MaxAllowPathsPerSession`.
pub const MAX_ALLOW_PATHS: usize = 8;
/// `gnovm/pkg/gnomod/parse.go`: `maxFileSize`, of a package's module file.
pub const MAX_MODULE_LEN: u64 = 4 << 10;
/// The module file of a package, and the deprecated one gno still reads.
pub const MODULE_FILE: &[u8] = b"gnomod.toml";
pub const OLD_MODULE_FILE: &[u8] = b"gno.mod";
/// `tm2/pkg/std/account.go`: `MaxSpendPeriod`, 30 days in seconds.
pub const MAX_SPEND_PERIOD: u64 = 30 * 24 * 60 * 60;

fn check(valid: bool) -> Result<(), Error> {
    if valid {
        Ok(())
    } else {
        Err(Error::InvalidValue)
    }
}

fn lower_or_digit(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

fn all(s: &[u8], class: impl Fn(u8) -> bool) -> bool {
    !s.is_empty() && s.iter().all(|&c| class(c))
}

/// tm2's `reFileName`, a stem in one case and any number of lowercase
/// extensions, or one of the bare names it lists; then the file types
/// `ValidateMemPackageAny` accepts, all of which are within the length
/// `reFileName` allows a last extension.
pub fn check_file_name(name: &[u8]) -> Result<(), Error> {
    const BARE: [&[u8]; 4] = [b"LICENSE", b"license", b"LICENCE", b"licence"];
    if name.len() > MAX_NAME_LEN {
        return Err(Error::InvalidValue);
    }
    if BARE.contains(&name) {
        return Ok(());
    }
    let extension = |c: u8| lower_or_digit(c) || c == b'_';
    let mut parts = name.split(|&c| c == b'.');
    let stem = parts.next().unwrap_or(&[]);
    let lower = all(stem, |c| lower_or_digit(c) || c == b'_' || c == b'-');
    let upper = all(stem, |c| {
        c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_' || c == b'-'
    });
    for part in parts {
        check(all(part, extension))?;
    }
    check((lower || upper) && is_package_file(name))
}

/// `goodFileXtns` and `goodFiles` of `gnovm/pkg/gnolang/mempackage.go`: the
/// files a package may hold.
fn is_package_file(name: &[u8]) -> bool {
    const EXTENSIONS: [&[u8]; 3] = [b".gno", b".toml", b".md"];
    const NAMES: [&[u8]; 5] = [
        b"license",
        b"license.txt",
        b"licence",
        b"licence.txt",
        b"gno.mod",
    ];
    EXTENSIONS.iter().any(|x| name.ends_with(x))
        || NAMES.iter().any(|n| name.eq_ignore_ascii_case(n))
}

/// The test files of a package, which gno stores and never executes.
pub fn is_test_file(name: &[u8]) -> bool {
    name.ends_with(b"_test.gno") || name.ends_with(b"_filetest.gno")
}

/// The files of a package the chain compiles and runs.
pub fn is_executed_file(name: &[u8]) -> bool {
    name.ends_with(b".gno") && !is_test_file(name)
}

/// Go's keywords, which no package can be named: gno reads the name from the
/// `package` clause of its files.
const KEYWORDS: [&[u8]; 25] = [
    b"break",
    b"case",
    b"chan",
    b"const",
    b"continue",
    b"default",
    b"defer",
    b"else",
    b"fallthrough",
    b"for",
    b"func",
    b"go",
    b"goto",
    b"if",
    b"import",
    b"interface",
    b"map",
    b"package",
    b"range",
    b"return",
    b"select",
    b"struct",
    b"switch",
    b"type",
    b"var",
];

/// `rePkgName` of `gnovm/pkg/gnolang/nodes.go`, `[a-z][a-z0-9_]+`, which is
/// tm2's with one more character, and not a keyword.
pub fn check_package_name(name: &[u8]) -> Result<(), Error> {
    const MIN_LEN: usize = 2;
    check(name.len() <= MAX_NAME_LEN && is_std_segment(name, MIN_LEN) && !KEYWORDS.contains(&name))
}

/// A segment of `rePkgPathStd`: a lowercase letter, then `[a-z0-9_]`.
fn is_std_segment(s: &[u8], min_len: usize) -> bool {
    s.len() >= min_len
        && s.first().is_some_and(u8::is_ascii_lowercase)
        && s.iter().all(|&c| lower_or_digit(c) || c == b'_')
}

/// `Re_name` of `gnovm/pkg/gnolang/mempackage.go`: a letter, then
/// alphanumerics with single `_` or `-` only between them.
fn is_gno_name(s: &[u8]) -> bool {
    let mut after_separator = false;
    for (i, &c) in s.iter().enumerate() {
        if lower_or_digit(c) {
            if i == 0 && c.is_ascii_digit() {
                return false;
            }
            after_separator = false;
        } else if (c == b'_' || c == b'-') && i > 0 && !after_separator {
            after_separator = true;
        } else {
            return false;
        }
    }
    !s.is_empty() && !after_separator
}

/// A label of a chain's domain, as `ASCIIDomain` of
/// `gno.land/pkg/sdk/vm/params.go` and `Re_domain` both allow it: 1 to 63
/// lowercase letters, digits and `-`, the `-` not at either end.
fn is_domain_label(label: &[u8]) -> bool {
    const MAX_LABEL: usize = 63;
    label.len() <= MAX_LABEL
        && all(label, |c| lower_or_digit(c) || c == b'-')
        && label[0] != b'-'
        && label[label.len() - 1] != b'-'
}

/// `Re_gnoUserPkgPath`: `domain.tld/<letter>/name[/name...]`, under a domain
/// a chain can have, since a package lives under its chain's. Returns the
/// letter, which tells a realm (`r`) from a pure package (`p`), and the
/// number of names.
fn user_path(path: &[u8]) -> Option<(u8, usize)> {
    const MIN_TLD: usize = 2;
    const MAX_TLD: usize = 63;
    let mut segments = path.split(|&c| c == b'/');
    let domain = segments.next()?;
    let mut labels = domain.rsplit(|&c| c == b'.');
    let tld = labels.next()?;
    let mut subdomains = 0;
    for label in labels {
        if !is_domain_label(label) {
            return None;
        }
        subdomains += 1;
    }
    if subdomains == 0
        || !(MIN_TLD..=MAX_TLD).contains(&tld.len())
        || !all(tld, |c| c.is_ascii_lowercase())
    {
        return None;
    }
    let &[letter] = segments.next()? else {
        return None;
    };
    if !letter.is_ascii_lowercase() {
        return None;
    }
    let mut names = 0;
    for name in segments {
        if !is_gno_name(name) {
            return None;
        }
        names += 1;
    }
    (names >= 1).then_some((letter, names))
}

/// What `m_call` may target: a realm (`IsRealmPath`) that a deployment can
/// have put there and that is not internal (`IsInternalPath`).
pub fn check_realm_path(path: &[u8]) -> Result<(), Error> {
    check(check_parked_path(path)?)?;
    // gno looks at the first "/internal" only.
    const INTERNAL: &[u8] = b"/internal";
    let internal = path
        .windows(INTERNAL.len())
        .position(|w| w == INTERNAL)
        .map(|at| &path[at + INTERNAL.len()..])
        .is_some_and(|rest| rest.is_empty() || rest[0] == b'/');
    check(!internal)
}

/// Where `m_addpkg` may deploy, as the VM keeper's `AddPackage` checks it: a
/// realm path or a pure package path that does not end in `_test` or
/// `_filetest`, nor in the element `filetests`, which `MemPackageType.Validate`
/// reserves. Returns whether it is a realm's.
pub fn check_deploy_path(path: &[u8]) -> Result<bool, Error> {
    check(path.len() <= MAX_NAME_LEN)?;
    let (letter, _) = user_path(path).ok_or(Error::InvalidValue)?;
    check(letter == b'r' || letter == b'p')?;
    check(!path.ends_with(b"_test") && !path.ends_with(b"_filetest"))?;
    check(!path.ends_with(b"/filetests"))?;
    Ok(letter == b'r')
}

/// `reVersionSuffix`: `v0`, `v1`, `v2`...
fn is_version_suffix(s: &[u8]) -> bool {
    match s.strip_prefix(b"v") {
        Some(b"0") => true,
        Some(digits) => all(digits, |c| c.is_ascii_digit()) && digits[0] != b'0',
        None => false,
    }
}

/// The name `ValidatePkgNameMatchesPath` gives the package deployed at a
/// path: its last element, or the one before a version suffix. Two version
/// suffixes in a row are refused.
fn package_name_at(path: &[u8]) -> Result<&[u8], Error> {
    let mut elements = path.rsplit(|&c| c == b'/');
    let last = elements.next().unwrap_or(&[]);
    if !is_version_suffix(last) {
        return Ok(last);
    }
    let before = elements.next().ok_or(Error::InvalidValue)?;
    check(!is_version_suffix(before))?;
    Ok(before)
}

/// `ValidatePkgNameMatchesPath`: a deployed package is named after its path.
pub fn check_name_matches_path(name: &[u8], path: &[u8]) -> Result<(), Error> {
    check(name == package_name_at(path)?)
}

/// A path at which a package can exist: one a deployment may have, whose
/// package would have a name gno accepts. Returns whether it is a realm's.
pub fn check_parked_path(path: &[u8]) -> Result<bool, Error> {
    let realm = check_deploy_path(path)?;
    check_package_name(package_name_at(path)?)?;
    Ok(realm)
}

/// The function of an `m_call`: Go's `token.IsIdentifier`, so letters, digits
/// and `_` only; and exported, so starting with an uppercase letter, as the VM
/// requires of a name called from outside its package. That leaves out the
/// names starting with a digit and Go's keywords, all in lowercase. ASCII is checked exactly. Other characters pass
/// unclassified, since telling Unicode letters apart needs tables the device
/// does not carry.
pub fn check_function_name(name: &[u8]) -> Result<(), Error> {
    check(
        !name.is_empty()
            && (name[0].is_ascii_uppercase() || !name[0].is_ascii())
            && name
                .iter()
                .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || !c.is_ascii()),
    )
}

/// What a session allow-path entry grants.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum AllowPath {
    /// `*`: every message a session may ever sign.
    Wildcard,
    /// `vm/run`: any script.
    Run,
    /// `vm/exec:<path>`: calls to that realm and to the realms below it.
    CallsUnder,
    /// `vm/exec`, `bank/send` or `bank/multisend`: that message type.
    MessageType,
}

/// `parseAllowPathsEntry` of `gno.land/pkg/gnoland/allow_paths.go`.
pub fn parse_allow_path(entry: &[u8]) -> Result<AllowPath, Error> {
    const CALL: &[u8] = b"vm/exec";
    match entry {
        b"*" => return Ok(AllowPath::Wildcard),
        b"vm/run" => return Ok(AllowPath::Run),
        b"vm/exec" | b"bank/send" | b"bank/multisend" => return Ok(AllowPath::MessageType),
        _ => {}
    }
    // Only a call entry takes a path, after the first colon.
    let path = entry
        .strip_prefix(CALL)
        .and_then(|rest| rest.strip_prefix(b":"))
        .ok_or(Error::InvalidValue)?;
    check(!path.is_empty() && !path.ends_with(b"/"))?;
    Ok(AllowPath::CallsUnder)
}
