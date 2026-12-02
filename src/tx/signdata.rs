//! The fields of a sign-data document, the off-chain proof that an address is
//! controlled by its signer.
//!
//! The rules mirror `SignDataPayload` in upstream gno's
//! `tm2/pkg/std/signdata.go`, which refuses to build or verify any other
//! document. Nothing here is normalised: a value is either the one form gno
//! accepts or it is refused.

use alloc::string::String;
use core::fmt::Write;

use super::Error;

/// The amino name of the document's single message.
pub const MSG_TYPE: &str = "sign/MsgSignData";

const MAX_ORIGIN_LEN: usize = 256;
const MAX_PURPOSE_LEN: usize = 64;
const MAX_LABEL_LEN: usize = 63;
const IPV4_FIELDS: usize = 4;
const IPV6_GROUPS: usize = 8;

fn check(valid: bool) -> Result<(), Error> {
    if valid {
        Ok(())
    } else {
        Err(Error::InvalidValue)
    }
}

/// Checks the text the user reads: non-empty UTF-8 with no control character
/// but the line feed, and neither U+2028 nor U+2029.
pub fn check_data(data: &[u8]) -> Result<(), Error> {
    let text = core::str::from_utf8(data).map_err(|_| Error::InvalidEncoding)?;
    let allowed = |c: char| c == '\n' || !(c.is_control() || c == '\u{2028}' || c == '\u{2029}');
    check(!text.is_empty() && text.chars().all(allowed))
}

/// Checks that the purpose is a name of 1 to 64 ASCII letters, digits and
/// `. _ / -`, so it cannot reshape the screen it is shown on.
pub fn check_purpose(purpose: &[u8]) -> Result<(), Error> {
    check(
        !purpose.is_empty()
            && purpose.len() <= MAX_PURPOSE_LEN
            && purpose
                .iter()
                .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'-')),
    )
}

/// Checks that the origin is written in gno's grammar: `scheme://host[:port]`
/// in lowercase and nothing after. For `http`, `https`, `ws` and `wss` the
/// scheme's default port is refused, so a web origin has the one spelling a
/// browser gives it. Other schemes have no default port here.
pub fn check_origin(origin: &[u8]) -> Result<(), Error> {
    check(origin.len() <= MAX_ORIGIN_LEN)?;
    let cut = origin
        .windows(3)
        .position(|w| w == b"://")
        .ok_or(Error::InvalidValue)?;
    let (scheme, hostport) = (&origin[..cut], &origin[cut + 3..]);
    check(is_scheme(scheme))?;

    // The port follows the last colon, unless that colon is inside an IPv6
    // host. `None` orders before any position, like a search that found nothing.
    let colon = hostport.iter().rposition(|&c| c == b':');
    let bracket = hostport.iter().rposition(|&c| c == b']');
    let (host, port) = match colon {
        Some(i) if colon > bracket => (&hostport[..i], Some(&hostport[i + 1..])),
        _ => (hostport, None),
    };
    check(is_host(host))?;
    match port {
        Some(port) => check(is_port(port, scheme)),
        None => Ok(()),
    }
}

/// A URI scheme (RFC 3986) in lowercase.
fn is_scheme(s: &[u8]) -> bool {
    matches!(s.first(), Some(b'a'..=b'z'))
        && s.iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'+' | b'-' | b'.'))
}

/// The port a browser leaves out of an origin with this scheme.
fn default_port(scheme: &[u8]) -> Option<u32> {
    match scheme {
        b"http" | b"ws" => Some(80),
        b"https" | b"wss" => Some(443),
        _ => None,
    }
}

/// A port from 1 to 65535 without leading zeros, other than the default.
fn is_port(port: &[u8], scheme: &[u8]) -> bool {
    const MAX_DIGITS: usize = 5;
    if port.is_empty()
        || port.len() > MAX_DIGITS
        || port[0] == b'0'
        || !port.iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let n = port
        .iter()
        .fold(0u32, |acc, &c| acc * 10 + (c - b'0') as u32);
    n <= u16::MAX as u32 && Some(n) != default_port(scheme)
}

/// A lowercase DNS name, an IPv4 address, or a bracketed IPv6 address.
fn is_host(host: &[u8]) -> bool {
    if let Some(rest) = host.strip_prefix(b"[") {
        return rest.strip_suffix(b"]").is_some_and(is_canonical_ipv6);
    }
    let is_label = |label: &[u8]| {
        !label.is_empty()
            && label.len() <= MAX_LABEL_LEN
            && label[0] != b'-'
            && label[label.len() - 1] != b'-'
            && label
                .iter()
                .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    };
    if !host.split(|&c| c == b'.').all(is_label) {
        return false;
    }
    // A browser reads a name whose last label is a number, in decimal or 0x
    // hex, as an IPv4 address, so it must be one in dotted decimal.
    let last = host.rsplit(|&c| c == b'.').next().unwrap_or(host);
    let numeric = last.iter().all(u8::is_ascii_digit)
        || last
            .strip_prefix(b"0x")
            .is_some_and(|hex| hex.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
    !numeric || is_ipv4(host)
}

/// Four decimal fields from 0 to 255, without leading zeros.
fn is_ipv4(host: &[u8]) -> bool {
    let is_field = |f: &[u8]| {
        const MAX_DIGITS: usize = 3;
        !f.is_empty()
            && f.len() <= MAX_DIGITS
            && (f.len() == 1 || f[0] != b'0')
            && f.iter().all(u8::is_ascii_digit)
            && f.iter().fold(0u32, |acc, &c| acc * 10 + (c - b'0') as u32) <= u8::MAX as u32
    };
    let mut fields = host.split(|&c| c == b'.');
    fields
        .by_ref()
        .take(IPV4_FIELDS)
        .filter(|f| is_field(f))
        .count()
        == IPV4_FIELDS
        && fields.next().is_none()
}

/// An IPv6 address in the one form RFC 5952 gives it, which is the form a
/// browser and Go's `netip.Addr.String` write. An IPv4-mapped address has a
/// dotted form there, so it is never canonical in hex.
///
/// The text is parsed leniently and compared with its own canonical
/// rendering, so only that rendering passes.
fn is_canonical_ipv6(text: &[u8]) -> bool {
    let Some(groups) = parse_ipv6(text) else {
        return false;
    };
    let ipv4_mapped = groups[..5].iter().all(|&g| g == 0) && groups[5] == 0xffff;
    !ipv4_mapped && format_ipv6(&groups).as_bytes() == text
}

/// Reads groups of lowercase hex digits separated by `:`, with at most one
/// `::` standing for the groups left out.
fn parse_ipv6(text: &[u8]) -> Option<[u16; IPV6_GROUPS]> {
    const GROUP_DIGITS: usize = 4;
    let mut groups = [0u16; IPV6_GROUPS];
    let mut count = 0;
    // The number of groups before the `::`.
    let mut gap = None;
    let mut rest = text;
    if let Some(after) = rest.strip_prefix(b"::") {
        gap = Some(0);
        rest = after;
    }
    while !rest.is_empty() {
        let digits = rest
            .iter()
            .take(GROUP_DIGITS)
            .take_while(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
            .count();
        if digits == 0 || count == IPV6_GROUPS {
            return None;
        }
        groups[count] = rest[..digits].iter().fold(0u16, |acc, &c| {
            let nibble = if c.is_ascii_digit() {
                c - b'0'
            } else {
                c - b'a' + 10
            };
            (acc << 4) | nibble as u16
        });
        count += 1;
        rest = &rest[digits..];
        if rest.is_empty() {
            break;
        }
        rest = rest.strip_prefix(b":")?;
        if let Some(after) = rest.strip_prefix(b":") {
            if gap.is_some() {
                return None;
            }
            gap = Some(count);
            rest = after;
        } else if rest.is_empty() {
            return None;
        }
    }
    match gap {
        None if count == IPV6_GROUPS => Some(groups),
        Some(before) if count < IPV6_GROUPS => {
            let after = count - before;
            groups.copy_within(before..count, IPV6_GROUPS - after);
            groups[before..IPV6_GROUPS - after].fill(0);
            Some(groups)
        }
        _ => None,
    }
}

/// Renders an IPv6 address as RFC 5952 does: lowercase hex without leading
/// zeros, the first longest run of two or more zero groups written `::`.
fn format_ipv6(groups: &[u16; IPV6_GROUPS]) -> String {
    let (mut zeros_start, mut zeros_end) = (IPV6_GROUPS, IPV6_GROUPS);
    let mut i = 0;
    while i < IPV6_GROUPS {
        let run = groups[i..].iter().take_while(|&&g| g == 0).count();
        if run >= 2 && run > zeros_end - zeros_start {
            (zeros_start, zeros_end) = (i, i + run);
        }
        i += run.max(1);
    }
    let mut out = String::new();
    let mut i = 0;
    while i < IPV6_GROUPS {
        if i == zeros_start {
            out.push_str("::");
            i = zeros_end;
            continue;
        }
        if i > 0 && i != zeros_end {
            out.push(':');
        }
        let _ = write!(out, "{:x}", groups[i]);
        i += 1;
    }
    out
}
