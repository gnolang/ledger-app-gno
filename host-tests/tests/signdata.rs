//! The sign-data document: an off-chain proof that the signer controls an
//! address (gno's `tm2/pkg/std/signdata.go`).

use host_tests::tx::{encoding, signdata, Error, Parser, Review, MAX_VALUE_LEN};
use host_tests::HostHashes;

/// The signer of gno's own sign-data vectors.
const SIGNER: &str = "g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5";
const OTHER: &str = "g1lw3n03x3zcqgxncq866pl8np5spd2kpdy7x0vf";

/// The payloads `tm2/pkg/std/signdata_test.go` pins, which another
/// implementation, `@cosmjs/amino`, rendered and signed.
const COSMJS_ASCII: &str = concat!(
    r#"{"account_number":"0","chain_id":"gnoland-1","fee":{"amount":[],"gas":"0"},"memo":"","#,
    r#""msgs":[{"type":"sign/MsgSignData","value":{"data":"hello","origin":"https://gno.land","#,
    r#""purpose":"auth/SignIn","signer":"g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5"}}],"sequence":"0"}"#,
);
const COSMJS_NON_ASCII: &str = concat!(
    r#"{"account_number":"0","chain_id":"gnoland-1","fee":{"amount":[],"gas":"0"},"memo":"","#,
    r#""msgs":[{"type":"sign/MsgSignData","value":{"data":"Sign in to Gnoland · 서명 · 🔑","#,
    r#""origin":"https://gno.land","purpose":"auth/SignIn","signer":"g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5"}}],"sequence":"0"}"#,
);
const COSMJS_ESCAPES: &str = concat!(
    r#"{"account_number":"0","chain_id":"gnoland-1","fee":{"amount":[],"gas":"0"},"memo":"","#,
    r#""msgs":[{"type":"sign/MsgSignData","value":{"data":"Sign in to \u003cgno.land\u003e \u0026 \"Gnoland\"\npath: C:\\gno\nnonce: 9UQVko4o","#,
    r#""origin":"https://gno.land","purpose":"auth/SignIn","signer":"g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5"}}],"sequence":"0"}"#,
);

fn parse_as(address: &str, doc: &str) -> Result<Review, Error> {
    let signer: [u8; encoding::ADDRESS_LEN] = address.as_bytes().try_into().unwrap();
    let mut p = Parser::<HostHashes>::new(signer);
    for c in doc.as_bytes().chunks(255) {
        p.feed(c)?;
    }
    p.finish()
}

fn parse(doc: &str) -> Result<Review, Error> {
    parse_as(SIGNER, doc)
}

fn fields(r: &Review) -> Vec<(&str, &str)> {
    r.fields
        .iter()
        .map(|f| (f.name.as_ref(), f.value.as_str()))
        .collect()
}

/// The whole review of a proof for `https://gno.land` and `auth/SignIn`.
fn expected(text: &str) -> Vec<(&str, &str)> {
    vec![
        ("Type", "Off-chain proof"),
        ("Origin", "https://gno.land"),
        ("Purpose", "auth/SignIn"),
        ("Chain ID", "gnoland-1"),
        ("Signer", SIGNER),
        ("Message", text),
    ]
}

/// COSMJS_ASCII with one substring replaced.
fn changed(from: &str, to: &str) -> String {
    assert!(COSMJS_ASCII.contains(from), "{from}");
    COSMJS_ASCII.replacen(from, to, 1)
}

fn expect_err(from: &str, to: &str, err: Error) {
    assert_eq!(parse(&changed(from, to)).err(), Some(err), "{from} -> {to}");
}

/// The document with `value` as its field `key`, written as JSON.
fn with_field(key: &str, json: &str) -> String {
    let current = match key {
        "data" => "hello",
        "origin" => "https://gno.land",
        "purpose" => "auth/SignIn",
        _ => panic!("{key}"),
    };
    changed(
        &format!("\"{key}\":\"{current}\""),
        &format!("\"{key}\":\"{json}\""),
    )
}

#[test]
fn reviews_what_other_implementations_sign() {
    let r = parse(COSMJS_ASCII).unwrap();
    assert!(r.off_chain && !r.blind && !r.runs_code);
    assert_eq!(fields(&r), expected("hello"));

    let r = parse(COSMJS_NON_ASCII).unwrap();
    assert_eq!(
        fields(&r),
        expected(concat!(
            r"Sign in to Gnoland \xc2\xb7 \xec\x84\x9c\xeb\xaa\x85 \xc2\xb7 ",
            r"\xf0\x9f\x94\x91"
        ))
    );

    let r = parse(COSMJS_ESCAPES).unwrap();
    assert_eq!(
        fields(&r),
        expected(r#"Sign in to <gno.land> & "Gnoland"\npath: C:\\gno\nnonce: 9UQVko4o"#)
    );
}

#[test]
fn a_transaction_is_never_reviewed_as_a_proof() {
    // A transaction whose other fields are all the proof's fixed ones pays
    // no fee, so it is no transaction either.
    let doc = concat!(
        r#"{"account_number":"0","chain_id":"gnoland-1","fee":{"amount":[],"gas":"0"},"memo":"","#,
        r#""msgs":[{"@type":"/auth.m_revoke_all_sessions","creator":"g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5"}],"sequence":"0"}"#,
    );
    assert_eq!(parse(doc).err(), Some(Error::InvalidCoins));
    let paid = doc.replacen(
        r#""amount":[]"#,
        r#""amount":[{"amount":"1","denom":"ugnot"}]"#,
        1,
    );
    // Nor does it have gas for its own bytes.
    assert_eq!(parse(&paid).err(), Some(Error::InvalidNumber));
    let paid = paid.replacen(r#""gas":"0""#, r#""gas":"1""#, 1);
    let r = parse(&paid).unwrap();
    assert!(!r.off_chain);
    assert_eq!(
        fields(&r)[..3],
        [
            ("Sequence", "0"),
            ("Signer", SIGNER),
            ("Type", "Revoke all sessions"),
        ]
    );
}

#[test]
fn everything_but_the_chain_and_the_message_is_fixed() {
    let invalid = Error::InvalidValue;
    expect_err(
        r#""account_number":"0""#,
        r#""account_number":"1""#,
        invalid,
    );
    expect_err(r#""gas":"0""#, r#""gas":"1""#, invalid);
    expect_err(r#""memo":"""#, r#""memo":"m""#, invalid);
    expect_err(r#""sequence":"0""#, r#""sequence":"1""#, invalid);
    expect_err(
        r#""amount":[]"#,
        r#""amount":[{"amount":"1","denom":"ugnot"}]"#,
        invalid,
    );
    expect_err(r#""chain_id":"gnoland-1""#, r#""chain_id":"""#, invalid);
    // Zero is written one way.
    expect_err(
        r#""sequence":"0""#,
        r#""sequence":"00""#,
        Error::InvalidNumber,
    );
    expect_err(
        r#""sequence":"0""#,
        r#""sequence":"""#,
        Error::InvalidNumber,
    );
}

#[test]
fn a_proof_is_one_message_and_nothing_else() {
    let msg = &COSMJS_ASCII
        [COSMJS_ASCII.find(r#"{"type""#).unwrap()..COSMJS_ASCII.find(r#"],"sequence""#).unwrap()];
    let send = concat!(
        r#"{"@type":"/bank.MsgSend","amount":"1ugnot","#,
        r#""from_address":"g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5","#,
        r#""to_address":"g1lw3n03x3zcqgxncq866pl8np5spd2kpdy7x0vf"}"#
    );
    // After a proof nothing follows. Before one, a transaction's message is
    // refused for the fee a proof does not have.
    for (msgs, err) in [
        (format!("{msg},{msg}"), Error::InvalidValue),
        (format!("{msg},{send}"), Error::InvalidValue),
        (format!("{send},{msg}"), Error::InvalidCoins),
        (send.to_string(), Error::InvalidCoins),
    ] {
        assert_eq!(parse(&changed(msg, &msgs)).err(), Some(err), "{msgs}");
    }
    // With a fee and gas the send is a transaction, and the proof after it
    // is refused.
    let paid = |msgs: &str| {
        changed(msg, msgs).replacen(
            r#""amount":[],"gas":"0""#,
            r#""amount":[{"amount":"1","denom":"ugnot"}],"gas":"1""#,
            1,
        )
    };
    assert!(parse(&paid(send)).is_ok(), "the send alone is valid");
    assert_eq!(
        parse(&paid(&format!("{send},{msg}"))).err(),
        Some(Error::InvalidValue)
    );
    expect_err(msg, "", Error::MissingKey);
}

#[test]
fn the_message_has_exactly_its_shape() {
    let unknown = Error::UnknownMessage;
    // `type` names only the sign-data message, and `@type` never does.
    expect_err(
        r#""type":"sign/MsgSignData""#,
        r#""type":"sign/MsgSignDat""#,
        unknown,
    );
    expect_err(
        r#""type":"sign/MsgSignData""#,
        r#""type":"/bank.MsgSend""#,
        unknown,
    );
    expect_err(
        r#""type":"sign/MsgSignData""#,
        r#""@type":"sign/MsgSignData""#,
        unknown,
    );
    expect_err(
        r#""type":"sign/MsgSignData","#,
        r#""@type":"/auth.m_revoke_all_sessions","type":"sign/MsgSignData","#,
        Error::InvalidCoins,
    );
    expect_err(r#""type":"sign/MsgSignData","#, "", Error::UnknownKey);
    // Nor does a proof's message take a transaction's tag after its own.
    expect_err(
        r#""type":"sign/MsgSignData","#,
        r#""type":"sign/MsgSignData","@type":"/bank.MsgSend","#,
        Error::UnknownKey,
    );
    expect_err(
        r#"{"type":"sign/MsgSignData","value":{"#,
        r#"{"value":{"type":"sign/MsgSignData","#,
        Error::UnknownKey,
    );
    expect_err(r#","value":{"#, r#"},{"#, Error::MissingKey);
    expect_err(r#""data":"hello","#, "", Error::MissingKey);
    expect_err(r#""origin":"https://gno.land","#, "", Error::MissingKey);
    expect_err(r#""purpose":"auth/SignIn","#, "", Error::MissingKey);
    expect_err(
        r#","signer":"g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5""#,
        "",
        Error::MissingKey,
    );
    expect_err(
        r#""value":{"#,
        r#""value":{"chain_id":"x","#,
        Error::UnknownKey,
    );
    expect_err(r#"}}],"#, r#"},"extra":""}],"#, Error::UnknownKey);
    expect_err(
        r#""value":{"data":"hello","origin":"https://gno.land","#,
        r#""value":{"origin":"https://gno.land","data":"hello","#,
        Error::MissingKey,
    );
    // The fields are in the message, not at the root.
    expect_err(
        r#""memo":"","#,
        r#""memo":"","origin":"https://gno.land","#,
        Error::UnknownKey,
    );
    expect_err(r#""value":{"#, r#""value":[{"#, Error::UnexpectedType);
}

#[test]
fn only_the_device_account_signs() {
    assert_eq!(
        parse_as(OTHER, COSMJS_ASCII).err(),
        Some(Error::SignerMismatch)
    );
    expect_err(SIGNER, OTHER, Error::SignerMismatch);
}

#[test]
fn data_is_text_without_control_characters() {
    // The same lists as gno's TestSignDataPayload_Data.
    for valid in [
        "hello",
        "line one\nline two",
        r#"a "quote" and a \ backslash"#,
        "<b>&amp;</b>",
        "서명 · 🔑",
        "\u{202e}",
    ] {
        assert_eq!(signdata::check_data(valid.as_bytes()), Ok(()), "{valid:?}");
    }
    for invalid in [
        "",
        "a\tb",
        "line one\r\nline two",
        "a\0b",
        "\u{1b}[31mred",
        "a\u{7f}b",
        "a\u{85}b",
        "a\u{2028}b",
        "a\u{2029}b",
    ] {
        assert_eq!(
            signdata::check_data(invalid.as_bytes()),
            Err(Error::InvalidValue),
            "{invalid:?}"
        );
    }
    assert_eq!(
        signdata::check_data(b"\xff\xfe"),
        Err(Error::InvalidEncoding)
    );

    // Through the document, each written as Go's encoder writes it.
    for json in [
        "",
        r"a\tb",
        r"a\r\nb",
        r"a\u0000b",
        r"\u001b[31mred",
        "a\u{7f}b",
        "a\u{85}b",
        r"a\u2028b",
        r"a\u2029b",
    ] {
        assert_eq!(
            parse(&with_field("data", json)).err(),
            Some(Error::InvalidValue),
            "{json:?}"
        );
    }
}

#[test]
fn line_feeds_and_backslashes_display_apart() {
    let text = |json: &str| {
        let r = parse(&with_field("data", json)).unwrap();
        r.fields.last().unwrap().value.clone()
    };
    assert_eq!(text(r"a\nb"), r"a\nb");
    assert_eq!(text(r"a\\nb"), r"a\\nb");
    assert_eq!(text(r"\n\n"), r"\n\n");
    // A right-to-left override is shown, not obeyed.
    assert_eq!(text("a\u{202e}b"), r"a\xe2\x80\xaeb");
}

#[test]
fn purpose_is_a_short_ascii_name() {
    // The same lists as gno's TestSignDataPayload_Purpose.
    let longest = "a".repeat(64);
    for valid in [
        "auth/SignIn",
        "username/Reserve",
        "v1.link-account_2",
        &longest,
    ] {
        assert_eq!(signdata::check_purpose(valid.as_bytes()), Ok(()), "{valid}");
        let r = parse(&with_field("purpose", valid)).unwrap();
        assert_eq!(fields(&r)[2], ("Purpose", valid));
    }
    let too_long = "a".repeat(65);
    for invalid in [
        "",
        "sign in",
        "auth/SignIn\nApprove: safe",
        "auth\tSignIn",
        "auth/SignIn\u{202e}",
        "аuth/SignIn", // a Cyrillic а
        "auth:SignIn",
        "<b>auth</b>",
        &too_long,
    ] {
        assert_eq!(
            signdata::check_purpose(invalid.as_bytes()),
            Err(Error::InvalidValue),
            "{invalid:?}"
        );
    }
    assert_eq!(
        signdata::check_purpose(b"\xff\xfe"),
        Err(Error::InvalidValue)
    );
    for json in [
        "",
        "sign in",
        r"auth/SignIn\nApprove",
        "auth:SignIn",
        &too_long,
    ] {
        assert_eq!(
            parse(&with_field("purpose", json)).err(),
            Some(Error::InvalidValue),
            "{json:?}"
        );
    }
}

#[test]
fn origin_is_written_as_a_browser_writes_it() {
    // The same lists as gno's TestSignDataPayload_Origin.
    let longest = format!("https://{}", "a".repeat(63) + &".a".repeat(90) + ".land");
    assert_eq!(longest.len(), 256);
    let one_too_long = format!("{longest}s");
    assert_eq!(one_too_long.len(), 257);
    for valid in [
        "https://gno.land",
        "https://xn--bcher-kva.example",
        "http://localhost:8888",
        "https://127.0.0.1:8443",
        "http://[::1]:26657",
        "https://[2001:db8::1]",
        "com.example.game://callback",
        "wss://gno.land",
        "ws://localhost:8080",
        "https://a.0xg",
        "https://gno.land:80",
        "http://gno.land:443",
        "custom://gno.land:80",
        "https://gno.land:65535",
        "https://gno.land:1",
        "https://255.255.255.255",
        "https://0.0.0.0",
        "https://[::]",
        "https://[1::]",
        "https://[::2:0:0:1]",
        "https://[1:0:0:2::3]",
        // Of two runs of zeros as long, the first is the one written `::`.
        "https://[1::2:0:0:3:4]",
        "https://[::1:0:0:0:2]",
        "https://[1:2:3:4:5:6:7:8]",
        "https://[1:0:3:4:5:6:7:8]",
        "https://[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]",
        &longest,
    ] {
        assert_eq!(signdata::check_origin(valid.as_bytes()), Ok(()), "{valid}");
        let r = parse(&with_field("origin", valid)).unwrap();
        assert_eq!(fields(&r)[1], ("Origin", valid));
    }
    let too_long = format!("https://{}land", "a.".repeat(130));
    for invalid in [
        "",
        "gno.land",
        "https://",
        "//gno.land",
        "HTTPS://gno.land",
        "https://Gno.land",
        "https://[1:0:0:2::3:4]",
        "https://[0:0:0:1::2]",
        "https://gno.land/",
        "https://gno.land/r/demo",
        "https://gno.land?x=1",
        "https://gno.land#x",
        "https://user@gno.land",
        "https://gno.land.",
        "https://gno..land",
        "https://-gno.land",
        "https://gno-.land",
        "https://bücher.example",
        "https://gno_land.example",
        "https://gno.land:443",
        "http://gno.land:80",
        "wss://gno.land:443",
        "ws://gno.land:80",
        "https://gno.land:",
        "https://gno.land:0",
        "https://gno.land:08443",
        "https://gno.land:65536",
        "https://gno.land:100000",
        "https://gno.land:+80",
        "https://gno.land:8 0",
        "https://127.1",
        "https://1.2.3.4.5",
        "https://1.2.3.256",
        "https://1.2.3.04",
        "https://0x7f000001",
        "https://a.0x10",
        "https://a.0x",
        "https://[::ffff:127.0.0.1]",
        "https://[::ffff:7f00:1]",
        "https://[64:ff9b::1.2.3.4]",
        "https://[2001:DB8::1]",
        "https://[2001:db8:0:0:0:0:0:1]",
        "https://[2001:0db8::1]",
        "https://[1:0:0:2:0:0:0:3]",
        "https://[1::2:0:0:0:3]",
        "https://[1:0::3:4:5:6:7:8]",
        "https://[1::3:4:5:6:7:8]",
        "https://[1:2:3:4:5:6:7]",
        "https://[1:2:3:4:5:6:7:8:9]",
        "https://[1:2:3:4:5:6:7:8::]",
        "https://[::1:2:3:4:5:6:7:8]",
        "https://[1:2:3:4::5:6:7:8]",
        &one_too_long,
        "https://[1::2::3]",
        "https://[:1]",
        "https://[1:]",
        "https://[12345::]",
        "https://[]",
        "https://[fe80::1%25en0]",
        "https://[::1",
        "https://[::1]x",
        "https://::1",
        "1https://gno.land",
        "https:/gno.land",
        "https://gno.land ",
        &format!("https://{}.land", "a".repeat(64)),
        &too_long,
    ] {
        assert_eq!(
            signdata::check_origin(invalid.as_bytes()),
            Err(Error::InvalidValue),
            "{invalid}"
        );
    }
    for json in [
        "",
        "https://gno.land/",
        "https://Gno.land",
        "https://gno.land:443",
    ] {
        assert_eq!(
            parse(&with_field("origin", json)).err(),
            Some(Error::InvalidValue),
            "{json:?}"
        );
    }
}

#[test]
fn spaces_in_the_text_are_counted_on_screen() {
    for (text, shown) in [
        (" ", r"\x20"),
        ("  ", r"\x20\x20"),
        (r"  \nto you ", r"\x20\x20\nto you\x20"),
        (r"a \n b", r"a\x20\n\x20b"),
    ] {
        let r = parse(&with_field("data", text)).unwrap();
        assert_eq!(r.fields.last().unwrap().value, shown, "{text:?}");
    }
    // The widest text there is: every byte a space, four characters each.
    let spaces = " ".repeat(MAX_VALUE_LEN);
    let r = parse(&with_field("data", &spaces)).unwrap();
    assert_eq!(
        r.fields.last().unwrap().value,
        r"\x20".repeat(MAX_VALUE_LEN)
    );
}

#[test]
fn the_text_is_shown_whole_or_refused() {
    // Each text ends in characters found nowhere else in it, so a review that
    // lost or altered its tail would not match.
    assert_eq!(MAX_VALUE_LEN, 512);
    let ascii = format!("{}<END", "a".repeat(MAX_VALUE_LEN - 4));
    let r = parse(&with_field("data", &ascii.replace('<', "\\u003c"))).unwrap();
    assert_eq!(r.fields.last().unwrap().name, "Message");
    assert_eq!(r.fields.last().unwrap().value, ascii);
    assert_eq!(
        parse(&with_field("data", &"a".repeat(MAX_VALUE_LEN + 1))).err(),
        Some(Error::ValueTooLong)
    );

    // The longest text at its widest on screen still fits the review: four
    // displayed characters for each byte of a non-ASCII character.
    let wide = format!("{}ü", "é".repeat(MAX_VALUE_LEN / 2 - 1));
    assert_eq!(wide.len(), MAX_VALUE_LEN);
    let r = parse(&with_field("data", &wide)).unwrap();
    let expected = format!("{}\\xc3\\xbc", "\\xc3\\xa9".repeat(MAX_VALUE_LEN / 2 - 1));
    assert_eq!(expected.len(), 4 * MAX_VALUE_LEN);
    assert_eq!(r.fields.last().unwrap().value, expected);
}
