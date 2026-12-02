//! The stateless rules gno v1.8.0 applies before executing a message, which
//! the device mirrors so that it never shows an operation the chain refuses.

use host_tests::tx::{
    encoding, rules, Error, Parser, Review, MAX_MESSAGES, MAX_REVIEW_BYTES, MAX_REVIEW_FIELDS,
    MAX_VALUE_LEN,
};
use host_tests::HostHashes;
use serde_json::Value;

struct Vectors {
    address: String,
    cases: Vec<(String, String)>,
}

fn vectors() -> Vectors {
    let v: Value =
        serde_json::from_str(include_str!("../../tests/vectors/sign_docs.json")).unwrap();
    Vectors {
        address: v["address"].as_str().unwrap().to_owned(),
        cases: v["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                (
                    c["name"].as_str().unwrap().to_owned(),
                    c["sign_bytes"].as_str().unwrap().to_owned(),
                )
            })
            .collect(),
    }
}

fn case(v: &Vectors, name: &str) -> String {
    v.cases.iter().find(|(n, _)| n == name).unwrap().1.clone()
}

fn parse(address: &str, doc: &str) -> Result<Review, Error> {
    let signer: [u8; encoding::ADDRESS_LEN] = address.as_bytes().try_into().unwrap();
    let mut p = Parser::<HostHashes>::new(signer);
    for c in doc.as_bytes().chunks(255) {
        p.feed(c)?;
    }
    p.finish()
}

/// The vector `name` with `from` replaced by `to`, parsed.
fn changed(v: &Vectors, name: &str, from: &str, to: &str) -> Result<Review, Error> {
    let doc = case(v, name);
    assert_eq!(doc.matches(from).count(), 1, "{name}: {from}");
    parse(&v.address, &doc.replacen(from, to, 1))
}

fn value<'a>(r: &'a Review, name: &str) -> &'a str {
    &r.fields.iter().find(|f| f.name == name).unwrap().value
}

/// What the review costs: label, displayed value and two bytes per field.
fn cost(r: &Review) -> usize {
    r.fields
        .iter()
        .map(|f| f.name.len() + f.value.len() + 2)
        .sum()
}

fn each(check: fn(&[u8]) -> Result<(), Error>, valid: &[&str], invalid: &[&str]) {
    for s in valid {
        assert_eq!(check(s.as_bytes()), Ok(()), "{s:?} should pass");
    }
    for s in invalid {
        assert_eq!(
            check(s.as_bytes()),
            Err(Error::InvalidValue),
            "{s:?} should fail"
        );
    }
}

#[test]
fn file_names_follow_gno() {
    let longest = format!("{}.gno", "a".repeat(rules::MAX_NAME_LEN - 4));
    let too_long = format!("{}.gno", "a".repeat(rules::MAX_NAME_LEN - 3));
    each(
        rules::check_file_name,
        &[
            "a.gno",
            "README.md",
            "readme.md",
            "READ.me",
            "gnomod.toml",
            "a_b-c.d_e.gno",
            "1.gno",
            "A-1_B.txt",
            "a.1234567",
            "LICENSE",
            "license",
            "LICENCE",
            "licence",
            "README",
            &longest,
        ],
        &[
            "",
            "a",
            "Readme.md",
            "readme.MD",
            "README.",
            "readme",
            "LICENSES",
            ".readme",
            "a..gno",
            "a.12345678",
            "a b.gno",
            "é.gno",
            "a/b.gno",
            "a.gno ",
            &too_long,
        ],
    );
}

#[test]
fn package_names_and_paths_follow_gno() {
    let longest = "a".repeat(rules::MAX_NAME_LEN);
    let too_long = "a".repeat(rules::MAX_NAME_LEN + 1);
    each(
        rules::check_package_name,
        &["a", "hello", "a_1", &longest],
        &["", "1a", "_a", "Hello", "a-b", "a.b", &too_long],
    );
    let longest_path = format!("gno.land/r/{}", "a".repeat(rules::MAX_NAME_LEN - 11));
    let too_long_path = format!("gno.land/r/{}", "a".repeat(rules::MAX_NAME_LEN - 10));
    each(
        rules::check_package_path,
        &[
            "gno.land/r/demo/hello",
            "gno.land/p/nt/ufmt",
            "a.b.co/x",
            "a-b.land/x_y-z",
            "math",
            "math/rand",
            "ab",
            &longest_path,
        ],
        &[
            "",
            "gno.land",
            "gno.land/",
            "gno.land/r//x",
            "Gno.land/r/x",
            "gno.l/r/x",
            "gno.land/r/x#y",
            "gno.land/r/X",
            "a",
            "math/r",
            "math//rand",
            "1math",
            &too_long_path,
        ],
    );
}

#[test]
fn a_call_targets_a_realm_and_a_function() {
    each(
        rules::check_realm_path,
        &[
            "gno.land/r/demo/boards",
            "gno.land/r/demo",
            "a.b.land/r/x/y-z_w",
            "gno.land/r/a_test",
            "gno.land/r/demo/internals",
            "gno.land/r/demo/x_tests",
        ],
        &[
            "",
            "gno.land/p/demo/x",
            "gno.land/e/x/run",
            "gno.land/r",
            "gno.land/r/",
            "land/r/x",
            "gno.land/r/demo/x_test",
            "gno.land/r/demo/internal",
            "gno.land/r/demo/internal/x",
            "gno.land/r/Demo",
            "gno.land/r/1demo",
            "gno.land/r/a--b",
            "gno.land/r/a_",
            "gno.land/r/demo/",
            "gno.l4nd/r/demo",
            "gno.land/rr/demo",
        ],
    );
    each(
        rules::check_identifier,
        &["Render", "_x", "CreateThread2", "Ünï", "x"],
        &["", "1x", "a-b", "a b", "a.b", "f()", "func", "type", "go"],
    );

    let v = vectors();
    let realm = r#""pkg_path":"gno.land/r/demo/boards""#;
    let func = r#""func":"CreateThread""#;
    for (from, to) in [
        (realm, r#""pkg_path":"""#),
        (realm, r#""pkg_path":"gno.land/p/demo/boards""#),
        (realm, r#""pkg_path":"gno.land/r/demo/internal/x""#),
        (func, r#""func":"""#),
        (func, r#""func":"Create Thread""#),
        (func, r#""func":"x);panic(1""#),
    ] {
        assert_eq!(
            changed(&v, "call", from, to).err(),
            Some(Error::InvalidValue),
            "{to}"
        );
    }
}

#[test]
fn approvals_name_a_package() {
    let v = vectors();
    let path = r#""pkg_path":"gno.land/r/demo/hello""#;
    for name in ["enable_pkg", "reject_pkg"] {
        assert_eq!(
            changed(&v, name, path, r#""pkg_path":"""#).err(),
            Some(Error::InvalidValue),
            "{name}"
        );
    }
}

#[test]
fn a_send_has_a_recipient() {
    let v = vectors();
    let zero = encoding::encode_address(&[0u8; 20]);
    let zero = std::str::from_utf8(&zero).unwrap();
    encoding::validate_address(zero.as_bytes()).unwrap();
    assert!(encoding::is_zero_address(zero.as_bytes()));
    assert!(!encoding::is_zero_address(v.address.as_bytes()));
    let to = r#""to_address":"g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5""#;
    assert_eq!(
        changed(&v, "send", to, &format!(r#""to_address":"{zero}""#)).err(),
        Some(Error::InvalidAddress)
    );
}

#[test]
fn a_denomination_is_at_most_274_bytes() {
    let v = vectors();
    let longest = "a".repeat(rules::MAX_DENOM_LEN);
    let too_long = "a".repeat(rules::MAX_DENOM_LEN + 1);
    // As a fee object.
    let fee = r#""denom":"ugnot""#;
    let r = changed(&v, "send", fee, &format!(r#""denom":"{longest}""#)).unwrap();
    assert_eq!(value(&r, "Fee"), format!("1000 {longest}"));
    assert_eq!(
        changed(&v, "send", fee, &format!(r#""denom":"{too_long}""#)).err(),
        Some(Error::InvalidCoins)
    );
    // As a coin string, in each field that takes one.
    for (name, from, field) in [
        ("send", r#""amount":"1234567ugnot""#, "amount"),
        ("call_send_no_args", r#""send":"5ugnot""#, "send"),
        ("run_max_send", r#""max_send":"250000ugnot""#, "max_send"),
        (
            "create_session",
            r#""spend_limit":"5000000ugnot""#,
            "spend_limit",
        ),
    ] {
        assert!(
            changed(&v, name, from, &format!(r#""{field}":"1{longest}""#)).is_ok(),
            "{name}"
        );
        assert_eq!(
            changed(&v, name, from, &format!(r#""{field}":"1{too_long}""#)).err(),
            Some(Error::InvalidCoins),
            "{name}"
        );
    }
}

#[test]
fn gas_and_chain_id_are_within_gno_limits() {
    let v = vectors();
    let gas = r#""gas":"100000""#;
    let r = changed(&v, "send", gas, &format!(r#""gas":"{}""#, rules::MAX_GAS)).unwrap();
    assert_eq!(value(&r, "Gas limit"), "1152921504606846975");
    assert_eq!(
        changed(
            &v,
            "send",
            gas,
            &format!(r#""gas":"{}""#, rules::MAX_GAS + 1)
        )
        .err(),
        Some(Error::InvalidNumber)
    );

    let chain = r#""chain_id":"test-chain""#;
    let longest = "c".repeat(rules::MAX_CHAIN_ID_LEN);
    let too_long = "c".repeat(rules::MAX_CHAIN_ID_LEN + 1);
    let r = changed(&v, "send", chain, &format!(r#""chain_id":"{longest}""#)).unwrap();
    assert_eq!(value(&r, "Chain ID"), longest);
    assert_eq!(
        changed(&v, "send", chain, &format!(r#""chain_id":"{too_long}""#)).err(),
        Some(Error::InvalidValue)
    );
    // The limit is a chain's. A proof names its chain ID as text.
    assert!(changed(
        &v,
        "sign_data",
        chain,
        &format!(r#""chain_id":"{too_long}""#)
    )
    .is_ok());
}

#[test]
fn a_session_grant_follows_gno() {
    use rules::AllowPath;
    for (entry, grant) in [
        ("*", AllowPath::Wildcard),
        ("vm/run", AllowPath::Run),
        ("vm/exec", AllowPath::MessageType),
        ("bank/send", AllowPath::MessageType),
        ("bank/multisend", AllowPath::MessageType),
        ("vm/exec:gno.land/r/demo/boards", AllowPath::CallsUnder),
        ("vm/exec:a:b", AllowPath::CallsUnder),
    ] {
        assert_eq!(
            rules::parse_allow_path(entry.as_bytes()),
            Ok(grant),
            "{entry}"
        );
    }
    for entry in [
        "",
        "*:gno.land/r/demo",
        "vm",
        "bank",
        "vm/add_package",
        "auth/create_session",
        "vm/exec:",
        "vm/exec:gno.land/r/demo/",
        "vm/run:gno.land/r/demo",
        "bank/send:x",
        "vm/execx",
        "VM/exec",
    ] {
        assert_eq!(
            rules::parse_allow_path(entry.as_bytes()),
            Err(Error::InvalidValue),
            "{entry:?}"
        );
    }

    let v = vectors();
    let paths = r#""allow_paths":["vm/exec:gno.land/r/demo/boards"],"#;
    let list = |n: usize| {
        let entries = vec![r#""bank/send""#; n].join(",");
        format!(r#""allow_paths":[{entries}],"#)
    };
    // gno refuses a session without allow-paths, which amino writes by
    // leaving the field out, and one with more than eight.
    assert_eq!(
        changed(&v, "create_session", paths, "").err(),
        Some(Error::MissingKey)
    );
    assert_eq!(
        changed(&v, "create_session", paths, r#""allow_paths":[],"#).err(),
        Some(Error::MissingKey)
    );
    let r = changed(&v, "create_session", paths, &list(rules::MAX_ALLOW_PATHS)).unwrap();
    assert_eq!(
        r.fields.iter().filter(|f| f.name == "Allowed").count(),
        rules::MAX_ALLOW_PATHS
    );
    // A message type is shown as written: only a call entry reaches below.
    assert_eq!(value(&r, "Allowed"), "bank/send");
    assert_eq!(
        changed(
            &v,
            "create_session",
            paths,
            &list(rules::MAX_ALLOW_PATHS + 1)
        )
        .err(),
        Some(Error::InvalidValue)
    );
    assert_eq!(
        changed(
            &v,
            "create_session",
            paths,
            r#""allow_paths":["vm/add_package"],"#
        )
        .err(),
        Some(Error::InvalidValue)
    );

    let period = r#""spend_period":"86400""#;
    let r = changed(
        &v,
        "create_session",
        period,
        &format!(r#""spend_period":"{}""#, rules::MAX_SPEND_PERIOD),
    )
    .unwrap();
    assert_eq!(value(&r, "Spend period"), "2592000 seconds");
    assert_eq!(
        changed(
            &v,
            "create_session",
            period,
            &format!(r#""spend_period":"{}""#, rules::MAX_SPEND_PERIOD + 1),
        )
        .err(),
        Some(Error::InvalidValue)
    );
}

#[test]
fn a_package_goes_where_gno_puts_it() {
    let v = vectors();
    // A deployment names its path.
    let path = r#""path":"gno.land/r/demo/hello""#;
    for to in [
        r#""path":"""#,
        r#""path":"gno.land""#,
        r#""path":"gno.land/r/Demo/hello""#,
    ] {
        assert_eq!(
            changed(&v, "addpkg", path, to).err(),
            Some(Error::InvalidValue),
            "{to}"
        );
    }
    let name = r#""name":"hello","path""#;
    assert_eq!(
        changed(&v, "addpkg", name, r#""name":"Hello","path""#).err(),
        Some(Error::InvalidValue)
    );
    assert_eq!(
        changed(&v, "addpkg", name, r#""name":"","path""#).err(),
        Some(Error::InvalidValue)
    );

    // A script runs at the caller's reserved path, which the chain sets.
    let reserved = format!(r#""path":"gno.land/e/{}/run""#, v.address);
    let r = parse(&v.address, &case(&v, "run")).unwrap();
    assert_eq!(
        value(&r, "Package"),
        format!("gno.land/e/{}/run", v.address)
    );
    let r = changed(&v, "run", &reserved, r#""path":"""#).unwrap();
    assert_eq!(value(&r, "Package"), "(assigned by chain)");
    for to in [
        r#""path":"gno.land/r/demo/hello""#.to_string(),
        r#""path":"gno.land/e/g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5/run""#.to_string(),
        format!(r#""path":"gno.land/e/{}/run/x""#, v.address),
        format!(r#""path":"other.land/e/{}/run""#, v.address),
    ] {
        assert_eq!(
            changed(&v, "run", &reserved, &to).err(),
            Some(Error::InvalidValue),
            "{to}"
        );
    }
}

/// An addpkg whose files are replaced by `names`, each with a tiny body.
fn addpkg_with_files(v: &Vectors, names: &[&str]) -> Result<Review, Error> {
    let doc = case(v, "addpkg");
    let start = doc.find("\"files\":[").unwrap() + "\"files\":[".len();
    let end = doc.find("],\"name\":\"hello\"").unwrap();
    let files: Vec<String> = names
        .iter()
        .map(|n| format!("{{\"body\":\"package hello\\n\",\"name\":\"{n}\"}}"))
        .collect();
    parse(
        &v.address,
        &format!("{}{}{}", &doc[..start], files.join(","), &doc[end..]),
    )
}

#[test]
fn package_files_are_named_as_gno_requires() {
    let v = vectors();
    assert!(addpkg_with_files(&v, &["LICENSE", "README.md", "a.gno", "gnomod.toml"]).is_ok());
    for name in ["Readme.md", "a", "a.GNO", "..gno", "a b.gno"] {
        assert_eq!(
            addpkg_with_files(&v, &[name]).err(),
            Some(Error::InvalidValue),
            "{name}"
        );
    }
    // Names that differ by case alone are refused, wherever the sort order
    // puts the other files.
    for names in [
        &["README.md", "readme.md"][..],
        &["README.md", "a.gno", "gnomod.toml", "readme.md"][..],
        &["A.gno", "B.gno", "a.gno"][..],
        &["LICENSE", "a.gno", "license"][..],
        &["A-1.md", "B.md", "a-1.md"][..],
    ] {
        assert_eq!(
            addpkg_with_files(&v, names).err(),
            Some(Error::InvalidValue),
            "{names:?}"
        );
    }
    assert!(addpkg_with_files(&v, &["A.gno", "B.gno", "c.gno", "d.gno"]).is_ok());

    // Sixteen names with an uppercase letter are remembered; one more is
    // past what the device compares.
    let upper: Vec<String> = (0..17).map(|i| format!("F{i:02}.gno")).collect();
    let upper: Vec<&str> = upper.iter().map(String::as_str).collect();
    assert!(addpkg_with_files(&v, &upper[..16]).is_ok());
    assert_eq!(
        addpkg_with_files(&v, &upper).err(),
        Some(Error::ReviewTooLarge)
    );
}

/// A call with `args` one-character arguments, repeated as `msgs` messages.
fn calls(v: &Vectors, msgs: usize, args: usize) -> Result<Review, Error> {
    let doc = case(v, "call");
    let start = doc.find("\"msgs\":[").unwrap() + "\"msgs\":[".len();
    let end = doc.find("],\"sequence\"").unwrap();
    let list = vec![r#""a""#; args].join(",");
    let msg = doc[start..end].replacen(
        r#""args":["1","Hello","World"]"#,
        &format!(r#""args":[{list}]"#),
        1,
    );
    assert_ne!(msg, doc[start..end]);
    parse(
        &v.address,
        &format!(
            "{}{}{}",
            &doc[..start],
            vec![msg; msgs].join(","),
            &doc[end..]
        ),
    )
}

#[test]
fn the_message_and_field_limits_stand_alone() {
    let v = vectors();
    // Sequence, signer, fee, gas and chain ID, then five fields per call.
    const FIXED: usize = 5;
    const PER_CALL: usize = 5;

    let r = calls(&v, MAX_MESSAGES, 1).unwrap();
    assert_eq!(r.fields.len(), FIXED + MAX_MESSAGES * (PER_CALL + 1));
    assert!(cost(&r) < MAX_REVIEW_BYTES / 2);
    assert_eq!(
        calls(&v, MAX_MESSAGES + 1, 1).err(),
        Some(Error::TooManyMessages)
    );

    let most_args = MAX_REVIEW_FIELDS - FIXED - PER_CALL;
    let r = calls(&v, 1, most_args).unwrap();
    assert_eq!(r.fields.len(), MAX_REVIEW_FIELDS);
    assert!(cost(&r) < MAX_REVIEW_BYTES / 2);
    assert_eq!(
        calls(&v, 1, most_args + 1).err(),
        Some(Error::ReviewTooLarge)
    );
}

#[test]
fn a_proof_is_charged_for_what_it_shows() {
    let v = vectors();
    // The widest text, and a chain ID sized to land exactly on the budget.
    let text = "é".repeat(MAX_VALUE_LEN / 2);
    let with = |chain: &str| {
        let doc = case(&v, "sign_data")
            .replacen(
                r#""chain_id":"test-chain""#,
                &format!(r#""chain_id":"{chain}""#),
                1,
            )
            .replacen(
                r#""data":"Sign in to gno.land\nnonce: 9UQVko4o""#,
                &format!(r#""data":"{text}""#),
                1,
            );
        parse(&v.address, &doc)
    };
    let base = cost(&with("c").unwrap());
    let room = MAX_REVIEW_BYTES - base;
    // Each `é` displays as eight characters, each `c` as one.
    let chain = format!("c{}{}", "é".repeat(room / 8), "c".repeat(room % 8));
    let r = with(&chain).unwrap();
    assert_eq!(cost(&r), MAX_REVIEW_BYTES);
    let names: Vec<&str> = r.fields.iter().map(|f| f.name.as_ref()).collect();
    assert_eq!(
        names,
        ["Type", "Origin", "Purpose", "Chain ID", "Signer", "Message"]
    );
    assert_eq!(
        with(&format!("{chain}c")).err(),
        Some(Error::ReviewTooLarge)
    );
}

#[test]
fn a_transaction_is_charged_for_what_it_shows() {
    let v = vectors();
    // The widest memo, then arguments sized to land exactly on the budget.
    let memo = "é".repeat(MAX_VALUE_LEN / 2);
    let with = |args: &[String]| {
        let list: Vec<String> = args.iter().map(|a| format!(r#""{a}""#)).collect();
        let doc = case(&v, "call")
            .replacen(r#""memo":"""#, &format!(r#""memo":"{memo}""#), 1)
            .replacen(
                r#""args":["1","Hello","World"]"#,
                &format!(r#""args":[{}]"#, list.join(",")),
                1,
            );
        parse(&v.address, &doc)
    };
    let first = "a".repeat(MAX_VALUE_LEN);
    let base = cost(&with(&[first.clone(), "a".to_string()]).unwrap());
    let room = MAX_REVIEW_BYTES - base;
    assert!(room > 0 && room < MAX_VALUE_LEN, "{room}");
    let exact = [first.clone(), "a".repeat(1 + room)];
    let r = with(&exact).unwrap();
    assert_eq!(cost(&r), MAX_REVIEW_BYTES);
    assert_eq!(r.fields[0].name, "Sequence");
    assert_eq!(
        with(&[first, "a".repeat(2 + room)]).err(),
        Some(Error::ReviewTooLarge)
    );
}
