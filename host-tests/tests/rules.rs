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
            "gnomod.toml",
            "A-1_B.toml",
            "a_b-c.d_e.gno",
            "1.gno",
            "LICENSE",
            "license",
            "LICENCE",
            "licence",
            "LICENSE.txt",
            "licence.txt",
            "gno.mod",
            "GNO.mod",
            &longest,
        ],
        &[
            "",
            "a",
            // Well-formed names of a type gno does not store.
            "README",
            "READ.me",
            "A-1_B.txt",
            "a.1234567",
            "a.go",
            "a.gen.go",
            "a.gno.txt",
            "license.md.txt",
            "gno.sum",
            "gno",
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
fn package_names_follow_gno() {
    let longest = "a".repeat(rules::MAX_NAME_LEN);
    let too_long = "a".repeat(rules::MAX_NAME_LEN + 1);
    each(
        rules::check_package_name,
        &["ab", "hello", "a_1", "a_", "form", "types", &longest],
        &[
            "", "a", "1a", "_a", "Hello", "a-b", "a.b", "for", "go", "type", "package", &too_long,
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
            "a.b.land/r/x-y/z_w",
            "gno.land/r/demo/internals",
            "gno.land/r/demo/x_tests",
            "gno.land/r/demo/boards/v2",
        ],
        &[
            "",
            // No deployment can put a realm at these.
            "a.b.land/r/x/y-z",
            "gno.land/r/a_test",
            "gno.land/r/demo/x",
            "gno.land/r/demo/for",
            "gno.land/r/demo/boards/v2/v3",
            "gno.land/r/demo/filetests",
            "gno.land/p/demo/boards",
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
        rules::check_function_name,
        &["Render", "CreateThread2", "X", "X_1", "Ünï", "ünï"],
        &[
            "", "1x", "A-b", "A b", "A.b", "F()", "func", "type", "go", "Func ",
            // Not exported, so no call from outside the realm reaches it.
            "render", "x", "_x", "_X",
        ],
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
    // Only a path a deployment can have: nothing else awaits an approval.
    for name in ["enable_pkg", "reject_pkg"] {
        for to in [
            "",
            "/",
            "hello",
            "gno.land/e/demo/hello",
            "gno.land/r/demo/hello_test",
            "-gno.land/r/demo/hello",
            // No package can have the name these paths give it.
            "gno.land/r/demo/my-pkg",
            "gno.land/r/demo/x",
            "gno.land/r/demo/hello/v2/v3",
        ] {
            assert_eq!(
                changed(&v, name, path, &format!(r#""pkg_path":"{to}""#)).err(),
                Some(Error::InvalidValue),
                "{name} {to:?}"
            );
        }
        for to in ["gno.land/p/demo/hello", "gno.land/r/my-org/hello/v2"] {
            let r = changed(&v, name, path, &format!(r#""pkg_path":"{to}""#)).unwrap();
            assert_eq!(value(&r, "Package"), to, "{name}");
        }
    }
}

#[test]
fn a_package_lives_under_a_domain_a_chain_can_have() {
    let label = "a".repeat(63);
    for (domain, ok) in [
        ("gno.land", true),
        ("a-b.c-d.land", true),
        ("9.land", true),
        (&format!("{label}.land")[..], true),
        (&format!("a{label}.land")[..], false),
        ("-gno.land", false),
        ("gno-.land", false),
        ("a.-b.land", false),
        ("a..land", false),
        (".land", false),
        ("gno.l", false),
        ("gno.l4nd", false),
        ("gno.la", true),
        (&format!("a.{label}")[..], true),
        (&format!("a.a{label}")[..], false),
    ] {
        for kind in ["r", "p"] {
            let path = format!("{domain}/{kind}/demo");
            assert_eq!(
                rules::check_deploy_path(path.as_bytes()).is_ok(),
                ok,
                "{path}"
            );
        }
        let realm = format!("{domain}/r/demo");
        assert_eq!(
            rules::check_realm_path(realm.as_bytes()).is_ok(),
            ok,
            "{realm}"
        );
    }
}

#[test]
fn no_message_names_a_path_longer_than_a_package_may_have() {
    let v = vectors();
    let longest = format!("gno.land/r/{}", "a".repeat(rules::MAX_NAME_LEN - 11));
    let too_long = format!("gno.land/r/{}", "a".repeat(rules::MAX_NAME_LEN - 10));
    assert_eq!(longest.len(), 256);
    for (name, path) in [
        ("call", r#""pkg_path":"gno.land/r/demo/boards""#),
        ("enable_pkg", r#""pkg_path":"gno.land/r/demo/hello""#),
        ("reject_pkg", r#""pkg_path":"gno.land/r/demo/hello""#),
    ] {
        let r = changed(&v, name, path, &format!(r#""pkg_path":"{longest}""#)).unwrap();
        let label = if name == "call" { "Realm" } else { "Package" };
        assert_eq!(value(&r, label), longest, "{name}");
        assert_eq!(
            changed(&v, name, path, &format!(r#""pkg_path":"{too_long}""#)).err(),
            Some(Error::InvalidValue),
            "{name}"
        );
    }
    // A deployment's own path has the same limit, under the name it ends in.
    let hello = r#""name":"hello","path":"gno.land/r/demo/hello""#;
    let name = "a".repeat(rules::MAX_NAME_LEN - 11);
    assert!(changed(
        &v,
        "addpkg",
        hello,
        &format!(r#""name":"{name}","path":"{longest}""#)
    )
    .is_ok());
    let name = "a".repeat(rules::MAX_NAME_LEN - 10);
    assert_eq!(
        changed(
            &v,
            "addpkg",
            hello,
            &format!(r#""name":"{name}","path":"{too_long}""#)
        )
        .err(),
        Some(Error::InvalidValue)
    );
}

#[test]
fn a_call_names_an_exported_function() {
    let v = vectors();
    let func = r#""func":"CreateThread""#;
    for to in [r#""func":"createThread""#, r#""func":"_CreateThread""#] {
        assert_eq!(
            changed(&v, "call", func, to).err(),
            Some(Error::InvalidValue),
            "{to}"
        );
    }
    assert!(changed(&v, "call", func, r#""func":"C""#).is_ok());
}

#[test]
fn a_package_fits_the_largest_transaction_a_chain_takes() {
    let v = vectors();
    assert_eq!(rules::MAX_TX_LEN, 8 * 1024 * 1024 - 128 * 1024);
    let limit = rules::MAX_TX_LEN as usize;
    // The names and bodies of the files count, decoded.
    let module = MODULE.len() + 8;
    let name = "a.gno";
    let fits = limit - module - name.len();
    assert!(with_sized_files(&v, "addpkg", &[(name, fits), (MODULE, 8)]).is_ok());
    assert_eq!(
        with_sized_files(&v, "addpkg", &[(name, fits + 1), (MODULE, 8)]).err(),
        Some(Error::ReviewTooLarge)
    );
    assert!(with_sized_files(&v, "run", &[(name, limit - name.len())]).is_ok());
    assert_eq!(
        with_sized_files(&v, "run", &[(name, limit - name.len() + 1)]).err(),
        Some(Error::ReviewTooLarge)
    );
    // The limit is the transaction's: two scripts that each fit do not
    // fit together, and the second is refused.
    let half = limit / 2 - name.len();
    let script = |size: usize| {
        let doc = case(&v, "run");
        let start = doc.find("\"msgs\":[").unwrap() + "\"msgs\":[".len();
        let end = doc.find("],\"sequence\"").unwrap();
        let message = &doc[start..end];
        let files = message.find("\"files\":[").unwrap() + "\"files\":[".len();
        let files_end = message.find("],\"name\":\"").unwrap();
        format!(
            "{}{{\"body\":\"{}\",\"name\":\"{name}\"}}{}",
            &message[..files],
            "a".repeat(size),
            &message[files_end..]
        )
    };
    let two = |first: usize, second: usize| {
        let doc = case(&v, "run");
        let start = doc.find("\"msgs\":[").unwrap() + "\"msgs\":[".len();
        let end = doc.find("],\"sequence\"").unwrap();
        let doc = format!(
            "{}{},{}{}",
            &doc[..start],
            script(first),
            script(second),
            &doc[end..]
        );
        parse(&v.address, &doc).map(|r| r.fields.len())
    };
    assert!(two(half, half).is_ok());
    assert_eq!(two(half, half + 1).err(), Some(Error::ReviewTooLarge));
    assert_eq!(two(half + 1, half).err(), Some(Error::ReviewTooLarge));
    // It is refused at the byte that passes the limit, not when the file ends.
    let doc = case(&v, "run");
    let body = doc.find("\"body\":\"").unwrap() + "\"body\":\"".len();
    let signer: [u8; encoding::ADDRESS_LEN] = v.address.as_bytes().try_into().unwrap();
    let mut p = Parser::<HostHashes>::new(signer);
    p.feed(&doc.as_bytes()[..body]).unwrap();
    let chunk = [b'a'; 4096];
    for _ in 0..limit / chunk.len() {
        p.feed(&chunk).unwrap();
    }
    assert_eq!(limit % chunk.len(), 0);
    let mut at_limit = Parser::<HostHashes>::new(signer);
    at_limit.feed(&doc.as_bytes()[..body]).unwrap();
    for _ in 0..limit / chunk.len() {
        at_limit.feed(&chunk).unwrap();
    }
    assert_eq!(p.feed(b"a"), Err(Error::ReviewTooLarge));
    // So is a file name, at its first byte past the limit and not at its end.
    assert_eq!(at_limit.feed(b"\",\"name\":\""), Ok(()));
    assert_eq!(at_limit.feed(b"a"), Err(Error::ReviewTooLarge));

    // Where a name passes both its own limit and the transaction's, the
    // one it passes first is reported, however the name is chunked.
    let name_limit = rules::MAX_NAME_LEN;
    let start = |room: usize| {
        let mut p = Parser::<HostHashes>::new(signer);
        p.feed(&doc.as_bytes()[..body]).unwrap();
        let fill = limit - room;
        for _ in 0..fill / chunk.len() {
            p.feed(&chunk).unwrap();
        }
        p.feed(&chunk[..fill % chunk.len()]).unwrap();
        p.feed(b"\",\"name\":\"").unwrap();
        p
    };
    for (room, err) in [
        (name_limit - 6, Error::ReviewTooLarge),
        (name_limit, Error::ValueTooLong),
        (name_limit + 1, Error::ValueTooLong),
    ] {
        let long = vec![b'a'; name_limit + 1];
        // In one chunk, byte by byte, and split just before the first limit.
        assert_eq!(start(room).feed(&long), Err(err), "{room}");
        let mut p = start(room);
        let bytewise = long.iter().find_map(|b| p.feed(&[*b]).err());
        assert_eq!(bytewise, Some(err), "{room}");
        let mut p = start(room);
        let cut = room.min(name_limit);
        assert_eq!(p.feed(&long[..cut]), Ok(()), "{room}");
        assert_eq!(p.feed(&long[cut..]), Err(err), "{room}");
    }

    // The bytes counted are decoded ones: a body of ampersands, each six
    // bytes in the payload, passes although its payload is over the limit.
    let ampersands = limit / 5;
    let escaped = format!(
        "{}{}{}",
        &doc[..body],
        "\\u0026".repeat(ampersands),
        &doc[body + doc[body..].find("\",\"name\"").unwrap()..]
    );
    assert!(escaped.len() > limit);
    assert!(parse(&v.address, &escaped).is_ok());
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
    assert_eq!(rules::MAX_DENOM_LEN, 274);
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
    assert_eq!(rules::MAX_CHAIN_ID_LEN, 50);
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
    assert_eq!(rules::MAX_ALLOW_PATHS, 8);
    let r = changed(&v, "create_session", paths, &list(rules::MAX_ALLOW_PATHS)).unwrap();
    assert_eq!(
        r.fields.iter().filter(|f| f.name == "Allowed").count(),
        rules::MAX_ALLOW_PATHS
    );
    // A grant that lets scripts run needs the setting wherever it stands.
    for (grant, warning) in [
        ("vm/run", "Session may run any script as you"),
        (
            "*",
            "Session may send coins, call any realm and run scripts",
        ),
    ] {
        for entries in [["bank/send", grant], [grant, "bank/send"]] {
            let list = format!(r#""allow_paths":["{}","{}"],"#, entries[0], entries[1]);
            let r = changed(&v, "create_session", paths, &list).unwrap();
            assert_eq!((r.blind, r.runs_code), (false, true), "{entries:?}");
            let allowed: Vec<&str> = r
                .fields
                .iter()
                .filter(|f| f.name == "Allowed")
                .map(|f| f.value.as_str())
                .collect();
            assert_eq!(allowed, entries, "{entries:?}");
            let warnings: Vec<&str> = r
                .fields
                .iter()
                .filter(|f| f.name == "Warning")
                .map(|f| f.value.as_str())
                .collect();
            assert_eq!(warnings, [warning], "{entries:?}");
        }
    }
    let r = changed(&v, "create_session", paths, &list(2)).unwrap();
    assert_eq!((r.blind, r.runs_code), (false, false));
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

    // A script runs at the caller's reserved path under the chain's own
    // domain, whichever of the two accepted paths the message carries.
    let reserved = format!(r#""path":"gno.land/e/{}/run""#, v.address);
    let r = parse(&v.address, &case(&v, "run")).unwrap();
    assert_eq!(value(&r, "Package"), "(assigned by chain)");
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

#[test]
fn a_deployment_goes_to_a_realm_or_a_pure_package() {
    let longest = format!("gno.land/r/{}", "a".repeat(rules::MAX_NAME_LEN - 11));
    for (path, realm) in [
        ("gno.land/r/demo/hello", true),
        ("gno.land/r/demo", true),
        ("gno.land/p/nt/ufmt/v0", false),
        ("gno.land/r/demo/internal/x", true),
        ("gno.land/r/demo/x_tests", true),
        ("gno.land/p/demo/x/v2", false),
        ("gno.land/r/demo/myfiletests", true),
        ("gno.land/r/filetests/x", true),
        (longest.as_str(), true),
    ] {
        assert_eq!(
            rules::check_deploy_path(path.as_bytes()),
            Ok(realm),
            "{path}"
        );
    }
    let too_long = format!("gno.land/r/{}", "a".repeat(rules::MAX_NAME_LEN - 10));
    for path in [
        "",
        "math",
        "math/rand",
        "gno.land/e/demo/run",
        "gno.land/x/demo",
        "gno.land/rr/demo",
        "gno.land/r",
        "gno.land/r/demo_test",
        "gno.land/r/demo/x_test",
        "gno.land/p/demo/x_filetest",
        "gno.land/r/demo/filetests",
        "gno.land/p/filetests",
        "gno.land/r/a__b",
        "gno.land/r/demo/x_",
        "gno.l/r/demo",
        too_long.as_str(),
    ] {
        assert_eq!(
            rules::check_deploy_path(path.as_bytes()),
            Err(Error::InvalidValue),
            "{path}"
        );
    }

    // A package is named after the last element of its path, or after the
    // one before a version.
    for (name, path, ok) in [
        ("hello", "gno.land/r/demo/hello", true),
        ("hello", "gno.land/r/demo/hello/v2", true),
        ("hello", "gno.land/r/demo/hello/v0", true),
        ("hello", "gno.land/r/demo/hello/v10", true),
        ("v2", "gno.land/r/demo/hello/v2", false),
        ("hello", "gno.land/r/demo/hello/v2/v3", false),
        ("v2", "gno.land/r/demo/hello/v2/v3", false),
        ("v02", "gno.land/r/demo/hello/v02", true),
        ("hello", "gno.land/r/demo/hello/v02", false),
        ("vx", "gno.land/r/demo/vx", true),
        ("demo", "gno.land/r/demo/hello", false),
        ("hell", "gno.land/r/demo/hello", false),
    ] {
        assert_eq!(
            rules::check_name_matches_path(name.as_bytes(), path.as_bytes()).is_ok(),
            ok,
            "{name} at {path}"
        );
    }

    let v = vectors();
    let path = r#""path":"gno.land/r/demo/hello""#;
    for to in [
        r#""path":"hello""#,
        r#""path":"gno.land/e/demo/hello""#,
        r#""path":"gno.land/r/demo/hi""#,
        r#""path":"gno.land/r/demo/hello/v1/v2""#,
    ] {
        assert_eq!(
            changed(&v, "addpkg", path, to).err(),
            Some(Error::InvalidValue),
            "{to}"
        );
    }
    // Each of these is named after its path, so only the path is at fault.
    let named = r#""name":"hello","path":"gno.land/r/demo/hello""#;
    for to in [
        r#""name":"hello_test","path":"gno.land/r/demo/hello_test""#,
        r#""name":"hello_filetest","path":"gno.land/r/demo/hello_filetest""#,
        r#""name":"filetests","path":"gno.land/r/demo/filetests""#,
        r#""name":"hello","path":"hello""#,
    ] {
        assert_eq!(
            changed(&v, "addpkg", named, to).err(),
            Some(Error::InvalidValue),
            "{to}"
        );
    }
    let r = changed(&v, "addpkg", path, r#""path":"gno.land/r/demo/hello/v2""#).unwrap();
    assert_eq!(value(&r, "Package"), "gno.land/r/demo/hello/v2");

    // A realm can spend the coins sent with its deployment. A pure package
    // never could, so gno refuses them.
    let pure = case(&v, "addpkg").replacen(path, r#""path":"gno.land/p/demo/hello""#, 1);
    let r = parse(&v.address, &pure).unwrap();
    assert_eq!(value(&r, "Send"), "None");
    let send = r#""send":"""#;
    assert_eq!(pure.matches(send).count(), 1);
    assert_eq!(
        parse(&v.address, &pure.replacen(send, r#""send":"1ugnot""#, 1)).err(),
        Some(Error::InvalidCoins)
    );
    let r = changed(&v, "addpkg", send, r#""send":"1ugnot""#).unwrap();
    assert_eq!(value(&r, "Send"), "0.000001 GNOT");
}

const MODULE: &str = "gnomod.toml";

/// The vector `name` with its package's files replaced by `files`, each a
/// name and a body of that many bytes.
fn with_sized_files(v: &Vectors, name: &str, files: &[(&str, usize)]) -> Result<Review, Error> {
    let doc = case(v, name);
    let start = doc.find("\"files\":[").unwrap() + "\"files\":[".len();
    let end = doc.find("],\"name\":\"").unwrap();
    let files: Vec<String> = files
        .iter()
        .map(|(n, size)| format!("{{\"body\":\"{}\",\"name\":\"{n}\"}}", "a".repeat(*size)))
        .collect();
    parse(
        &v.address,
        &format!("{}{}{}", &doc[..start], files.join(","), &doc[end..]),
    )
}

/// The vector `name` with its package's files replaced by `names`, each with
/// a tiny body.
fn with_files(v: &Vectors, name: &str, names: &[&str]) -> Result<Review, Error> {
    let files: Vec<(&str, usize)> = names.iter().map(|n| (*n, 8)).collect();
    with_sized_files(v, name, &files)
}

/// A deployment of `names` and of the module file every deployment has, put
/// where the names' order wants it.
fn addpkg_with_files(v: &Vectors, names: &[&str]) -> Result<Review, Error> {
    let mut names = names.to_vec();
    if !names.contains(&MODULE) {
        let at = names
            .iter()
            .position(|n| *n > MODULE)
            .unwrap_or(names.len());
        names.insert(at, MODULE);
    }
    with_files(v, "addpkg", &names)
}

#[test]
fn a_package_has_the_module_file_gno_reads() {
    let v = vectors();
    // A deployment has a gnomod.toml and no gno.mod. A script needs neither.
    assert!(with_files(&v, "addpkg", &["a.gno", MODULE]).is_ok());
    for names in [
        &["a.gno"][..],
        &["a.gno", "gno.mod"][..],
        &["a.gno", "gno.mod", MODULE][..],
        &["GNOMOD.toml", "a.gno"][..],
        &["a.gno", "gnomod.md"][..],
    ] {
        assert_eq!(
            with_files(&v, "addpkg", names).err(),
            Some(Error::InvalidValue),
            "{names:?}"
        );
    }
    for names in [
        &["a.gno"][..],
        &["a.gno", "gno.mod"][..],
        &["a.gno", MODULE][..],
    ] {
        assert!(with_files(&v, "run", names).is_ok(), "{names:?}");
    }

    // `gnomod.toml` is at most 4096 bytes in both messages, and so is a
    // script's `gno.mod` when it has no `gnomod.toml`.
    let limit = rules::MAX_MODULE_LEN as usize;
    assert_eq!(limit, 4096);
    for (name, module) in [("addpkg", MODULE), ("run", MODULE), ("run", "gno.mod")] {
        assert!(
            with_sized_files(&v, name, &[("a.gno", 8), (module, limit)]).is_ok(),
            "{name} {module}"
        );
        assert_eq!(
            with_sized_files(&v, name, &[("a.gno", 8), (module, limit + 1)]).err(),
            Some(Error::InvalidValue),
            "{name} {module}"
        );
    }
    // gno reads the deprecated file only when the script has no other.
    assert!(with_sized_files(
        &v,
        "run",
        &[("a.gno", 8), ("gno.mod", limit + 1), (MODULE, limit)]
    )
    .is_ok());
    assert_eq!(
        with_sized_files(
            &v,
            "run",
            &[("a.gno", 8), ("gno.mod", limit), (MODULE, limit + 1)]
        )
        .err(),
        Some(Error::InvalidValue)
    );
    // No other file is limited.
    assert!(with_sized_files(&v, "addpkg", &[("a.gno", limit + 1), (MODULE, 8)]).is_ok());
}

#[test]
fn a_package_holds_a_file_the_chain_executes() {
    let v = vectors();
    for name in ["addpkg", "run"] {
        assert!(
            with_files(&v, name, &["README.md", "a.gno", MODULE]).is_ok(),
            "{name}"
        );
        for names in [&["README.md", MODULE][..], &["LICENSE", MODULE][..]] {
            assert_eq!(
                with_files(&v, name, names).err(),
                Some(Error::InvalidValue),
                "{name} {names:?}"
            );
        }
    }
    // A deployment stores its tests beside the code, but not without code.
    assert!(addpkg_with_files(&v, &["a.gno", "a_filetest.gno", "a_test.gno"]).is_ok());
    for names in [&["a_test.gno"][..], &["a_filetest.gno", "a_test.gno"][..]] {
        assert_eq!(
            addpkg_with_files(&v, names).err(),
            Some(Error::InvalidValue),
            "{names:?}"
        );
    }
    // A script carries no tests, even beside its code.
    for names in [
        &["a.gno", "a_test.gno"][..],
        &["a.gno", "a_filetest.gno"][..],
    ] {
        assert_eq!(
            with_files(&v, "run", names).err(),
            Some(Error::InvalidValue),
            "{names:?}"
        );
    }
}

#[test]
fn a_transaction_pays_a_fee() {
    let v = vectors();
    let fee = r#""fee":{"amount":[{"amount":"1000","denom":"ugnot"}],"gas":"100000"}"#;
    let free = r#""fee":{"amount":[],"gas":"100000"}"#;
    for name in ["send", "send_memo"] {
        assert_eq!(
            changed(&v, name, fee, free).err(),
            Some(Error::InvalidCoins),
            "{name}"
        );
    }
    // Nor does one without gas, which pays for its own bytes first.
    let gas = r#""gas":"100000""#;
    assert_eq!(
        changed(&v, "send", gas, r#""gas":"0""#).err(),
        Some(Error::InvalidNumber)
    );
    assert!(changed(&v, "send", gas, r#""gas":"1""#).is_ok());
    // Both are refused when the first message's type closes, before any of
    // the message is read.
    for (doc, err) in [
        (case(&v, "send").replacen(fee, free, 1), Error::InvalidCoins),
        (
            case(&v, "send").replacen(gas, r#""gas":"0""#, 1),
            Error::InvalidNumber,
        ),
    ] {
        let opened =
            doc.find(r#""@type":"/bank.MsgSend""#).unwrap() + r#""@type":"/bank.MsgSend""#.len();
        let signer: [u8; encoding::ADDRESS_LEN] = v.address.as_bytes().try_into().unwrap();
        let mut p = Parser::<HostHashes>::new(signer);
        assert_eq!(p.feed(&doc.as_bytes()[..opened - 1]), Ok(()));
        assert_eq!(p.feed(&doc.as_bytes()[opened - 1..opened]), Err(err));
    }
}

#[test]
fn a_session_key_is_not_the_signers_own() {
    let v = vectors();
    let all: Value =
        serde_json::from_str(include_str!("../../tests/vectors/sign_docs.json")).unwrap();
    let hex = all["pubkey"].as_str().unwrap();
    let key: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(key.len(), 33);
    let own = base64(&key);
    for name in ["create_session", "revoke_session"] {
        let doc = case(&v, name);
        let (head, tail) = doc
            .split_once(r#""@type":"/tm.PubKeySecp256k1","value":""#)
            .unwrap();
        let (_, tail) = tail.split_once('"').unwrap();
        let doc = format!(r#"{head}"@type":"/tm.PubKeySecp256k1","value":"{own}"{tail}"#);
        assert_eq!(
            parse(&v.address, &doc).err(),
            Some(Error::InvalidValue),
            "{name}"
        );
    }
}

#[test]
fn package_files_are_named_as_gno_requires() {
    let v = vectors();
    assert!(addpkg_with_files(&v, &["LICENSE", "README.md", "a.gno", "gnomod.toml"]).is_ok());
    for name in ["Readme.md", "a", "a.GNO", "..gno", "a b.gno"] {
        assert_eq!(
            addpkg_with_files(&v, &[name, "x.gno"]).err(),
            Some(Error::InvalidValue),
            "{name}"
        );
    }
    // Names that differ by case alone are refused, wherever the sort order
    // puts the other files.
    for names in [
        &["README.md", "readme.md", "x.gno"][..],
        &["README.md", "a.gno", "gnomod.toml", "readme.md"][..],
        &["A.gno", "B.gno", "a.gno"][..],
        &["LICENSE", "a.gno", "license"][..],
        &["A-1.md", "B.md", "a-1.md", "x.gno"][..],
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

    assert_eq!((MAX_MESSAGES, MAX_REVIEW_FIELDS), (8, 58));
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
    assert_eq!((MAX_REVIEW_BYTES, MAX_VALUE_LEN), (3072, 512));
    let memo = "é".repeat(MAX_VALUE_LEN / 2);
    let doc_of = |args: &[String]| {
        let list: Vec<String> = args.iter().map(|a| format!(r#""{a}""#)).collect();
        let doc = case(&v, "call")
            .replacen(r#""memo":"""#, &format!(r#""memo":"{memo}""#), 1)
            .replacen(
                r#""args":["1","Hello","World"]"#,
                &format!(r#""args":[{}]"#, list.join(",")),
                1,
            );
        assert!(doc.ends_with(r#""sequence":"3"}"#));
        doc
    };
    let with = |args: &[String]| parse(&v.address, &doc_of(args));
    let first = "a".repeat(MAX_VALUE_LEN);
    let base = cost(&with(&[first.clone(), "a".to_string()]).unwrap());
    let room = MAX_REVIEW_BYTES - base;
    assert!(room > 0 && room < MAX_VALUE_LEN, "{room}");
    let exact = [first.clone(), "a".repeat(1 + room)];
    let r = with(&exact).unwrap();
    assert_eq!(cost(&r), MAX_REVIEW_BYTES);
    assert_eq!(r.fields[0].name, "Sequence");
    assert_eq!(
        with(&[first.clone(), "a".repeat(2 + room)]).err(),
        Some(Error::ReviewTooLarge)
    );

    // The sequence's bytes are counted when it closes, the signer's only
    // when the payload ends. An argument longer by the signer's cost still
    // lets the sequence in, and is refused at the end; one byte more is
    // refused at the quote that closes the sequence.
    let signer_cost = "Signer".len() + v.address.len() + 2;
    let stage = |extra: usize| {
        let doc = doc_of(&[first.clone(), "a".repeat(1 + room + extra)]);
        let closes = doc.len() - 1;
        let signer: [u8; encoding::ADDRESS_LEN] = v.address.as_bytes().try_into().unwrap();
        let mut p = Parser::<HostHashes>::new(signer);
        p.feed(&doc.as_bytes()[..closes - 1]).unwrap();
        let at_quote = p.feed(&doc.as_bytes()[closes - 1..closes]);
        let at_brace = at_quote.and_then(|()| p.feed(b"}"));
        let at_end = at_brace.and_then(|()| p.finish().map(drop));
        (at_quote, at_brace, at_end)
    };
    let over = Err(Error::ReviewTooLarge);
    assert_eq!(stage(0), (Ok(()), Ok(()), Ok(())));
    assert_eq!(stage(signer_cost), (Ok(()), Ok(()), over));
    assert_eq!(stage(signer_cost + 1), (over, over, over));
}

#[test]
fn every_message_names_the_device_account_as_its_signer() {
    let v = vectors();
    let other = "g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5";
    for (name, field) in [
        ("send", "from_address"),
        ("call", "caller"),
        ("addpkg", "creator"),
        ("run", "caller"),
        ("enable_pkg", "approver"),
        ("reject_pkg", "sender"),
        ("create_session", "creator"),
        ("revoke_session", "creator"),
        ("revoke_all_sessions", "creator"),
        ("sign_data", "signer"),
    ] {
        let own = format!(r#","{field}":"{}""#, v.address);
        assert_eq!(
            changed(&v, name, &own, "").err(),
            Some(Error::MissingKey),
            "{name}"
        );
        assert_eq!(
            changed(&v, name, &own, &format!(r#","{field}":"{other}""#)).err(),
            Some(Error::SignerMismatch),
            "{name}"
        );
    }
}

/// The vector `name` with the send vector's message after its own.
fn followed_by_a_send(v: &Vectors, name: &str) -> String {
    let send = case(v, "send");
    let message = &send[send.find("\"msgs\":[").unwrap() + "\"msgs\":[".len()
        ..send.find("],\"sequence\"").unwrap()];
    let doc = case(v, name);
    let end = doc.find("],\"sequence\"").unwrap();
    format!("{},{}{}", &doc[..end], message, &doc[end..])
}

#[test]
fn a_later_message_does_not_lift_the_gate() {
    let v = vectors();
    for (name, blind) in [
        ("addpkg", true),
        ("run", true),
        ("create_session_run", false),
        ("create_session_minimal", false),
    ] {
        let alone = parse(&v.address, &case(&v, name)).unwrap();
        assert_eq!((alone.blind, alone.runs_code), (blind, true), "{name}");
        let r = parse(&v.address, &followed_by_a_send(&v, name)).unwrap();
        assert_eq!((r.blind, r.runs_code), (blind, true), "{name} then a send");
        assert_eq!(r.fields.iter().filter(|f| f.name == "Message 2").count(), 1);
    }
    let r = parse(&v.address, &followed_by_a_send(&v, "send")).unwrap();
    assert_eq!((r.blind, r.runs_code), (false, false));
}

#[test]
fn an_earlier_message_does_not_lift_the_gate() {
    let v = vectors();
    let send = case(&v, "send");
    let open = "\"msgs\":[";
    let message =
        &send[send.find(open).unwrap() + open.len()..send.find("],\"sequence\"").unwrap()];
    for (name, blind) in [
        ("addpkg", true),
        ("run", true),
        ("create_session_run", false),
        ("create_session_minimal", false),
    ] {
        let doc = case(&v, name);
        let at = doc.find(open).unwrap() + open.len();
        let doc = format!("{}{},{}", &doc[..at], message, &doc[at..]);
        let r = parse(&v.address, &doc).unwrap();
        assert_eq!((r.blind, r.runs_code), (blind, true), "a send then {name}");
        assert_eq!(r.fields.iter().filter(|f| f.name == "Message 2").count(), 1);
    }
}

#[test]
fn numbered_labels_are_charged_for_their_length() {
    let v = vectors();
    let memo = "é".repeat(MAX_VALUE_LEN / 2);
    let call = case(&v, "call");
    let start = call.find("\"msgs\":[").unwrap() + "\"msgs\":[".len();
    let end = call.find("],\"sequence\"").unwrap();
    let doc_of = |first: usize, second: usize| {
        let message = |len: usize| {
            let msg = call[start..end].replacen(
                r#""args":["1","Hello","World"]"#,
                &format!(r#""args":["{}"]"#, "a".repeat(len)),
                1,
            );
            assert_ne!(msg, call[start..end]);
            msg
        };
        format!(
            "{}{},{}{}",
            &call[..start],
            message(first),
            message(second),
            &call[end..]
        )
        .replacen(r#""memo":"""#, &format!(r#""memo":"{memo}""#), 1)
    };
    let base = cost(&parse(&v.address, &doc_of(1, 1)).unwrap());
    let room = MAX_REVIEW_BYTES - base;
    assert!(room > 0 && room < 2 * (MAX_VALUE_LEN - 1), "{room}");
    let first = 1 + room.min(MAX_VALUE_LEN - 1);
    let second = 1 + room - (first - 1);
    let r = parse(&v.address, &doc_of(first, second)).unwrap();
    assert_eq!(cost(&r), MAX_REVIEW_BYTES);
    assert_eq!(
        r.fields
            .iter()
            .filter(|f| f.name.starts_with("Message "))
            .count(),
        2
    );
    // One byte more is within the limit until the labels are numbered,
    // which the end of the payload does.
    let doc = doc_of(first, second + 1);
    let signer: [u8; encoding::ADDRESS_LEN] = v.address.as_bytes().try_into().unwrap();
    let mut p = Parser::<HostHashes>::new(signer);
    assert_eq!(p.feed(doc.as_bytes()), Ok(()));
    assert_eq!(p.finish().err(), Some(Error::ReviewTooLarge));
}

#[test]
fn a_denomination_has_its_characters_and_its_shortest_length() {
    let v = vectors();
    let fee = r#""denom":"ugnot""#;
    let amount = r#""amount":"1234567ugnot""#;
    for denom in ["_abc", "1abc", "Abc", "ab!", "abC", "ab c", "ab", "a", ""] {
        assert_eq!(
            changed(&v, "send", fee, &format!(r#""denom":"{denom}""#)).err(),
            Some(Error::InvalidCoins),
            "fee {denom}"
        );
        // In a coin string a leading digit belongs to the amount.
        if denom.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        assert_eq!(
            changed(&v, "send", amount, &format!(r#""amount":"5{denom}""#)).err(),
            Some(Error::InvalidCoins),
            "amount {denom}"
        );
    }
    for denom in ["/abc", "abc", "a_.:/-9"] {
        let r = changed(&v, "send", fee, &format!(r#""denom":"{denom}""#)).unwrap();
        assert_eq!(value(&r, "Fee"), format!("1000 {denom}"));
        let r = changed(&v, "send", amount, &format!(r#""amount":"5{denom}""#)).unwrap();
        assert_eq!(value(&r, "Amount"), format!("5 {denom}"));
    }
}

fn good_key() -> String {
    base64(&[0x02; 33])
}

/// Standard base64 of bytes whose length is a multiple of three.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    assert_eq!(bytes.len() % 3, 0);
    bytes
        .chunks(3)
        .flat_map(|g| {
            let n = (g[0] as usize) << 16 | (g[1] as usize) << 8 | g[2] as usize;
            [n >> 18, n >> 12 & 63, n >> 6 & 63, n & 63].map(|i| ALPHABET[i] as char)
        })
        .collect()
}

#[test]
fn signed_numbers_end_at_the_largest_gno_holds() {
    let v = vectors();
    let max = i64::MAX.to_string();
    let over = (i64::MAX as u64 + 1).to_string();
    // Coin amounts and the fee.
    for (name, from, field) in [
        ("send", r#""amount":"1234567ugnot""#, "Amount"),
        ("call_send_no_args", r#""send":"5ugnot""#, "Send"),
    ] {
        let key = from.split(':').next().unwrap();
        let r = changed(&v, name, from, &format!(r#"{key}:"{max}foo""#)).unwrap();
        assert_eq!(value(&r, field), format!("{max} foo"), "{name}");
        assert_eq!(
            changed(&v, name, from, &format!(r#"{key}:"{over}foo""#)).err(),
            Some(Error::InvalidCoins),
            "{name}"
        );
    }
    let fee = r#"{"amount":"1000","denom":"ugnot"}"#;
    let r = changed(
        &v,
        "send",
        fee,
        &format!(r#"{{"amount":"{max}","denom":"foo"}}"#),
    )
    .unwrap();
    assert_eq!(value(&r, "Fee"), format!("{max} foo"));
    assert_eq!(
        changed(
            &v,
            "send",
            fee,
            &format!(r#"{{"amount":"{over}","denom":"foo"}}"#)
        )
        .err(),
        Some(Error::InvalidCoins)
    );
    // A height and an expiry.
    let height = r#""pkg_height":"42""#;
    let r = changed(
        &v,
        "enable_pkg",
        height,
        &format!(r#""pkg_height":"{max}""#),
    )
    .unwrap();
    assert_eq!(value(&r, "Submitted at"), format!("block {max}"));
    assert_eq!(
        changed(
            &v,
            "enable_pkg",
            height,
            &format!(r#""pkg_height":"{over}""#)
        )
        .err(),
        Some(Error::InvalidNumber)
    );
    let expiry = r#""expires_at":"1798761600""#;
    let r = changed(
        &v,
        "create_session",
        expiry,
        &format!(r#""expires_at":"{max}""#),
    )
    .unwrap();
    assert_eq!(value(&r, "Expires"), "292277026596-12-04 15:30:07 UTC");
    assert_eq!(
        changed(
            &v,
            "create_session",
            expiry,
            &format!(r#""expires_at":"{over}""#)
        )
        .err(),
        Some(Error::InvalidNumber)
    );
}

#[test]
fn a_package_hash_and_a_session_key_have_their_exact_form() {
    let v = vectors();
    let hash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    let field = format!(r#""pkg_hash":"{hash}""#);
    for to in [
        &hash[..63],
        &format!("{hash}0")[..],
        &hash.to_uppercase()[..],
        &format!("g{}", &hash[1..])[..],
        "",
    ] {
        assert_eq!(
            changed(&v, "enable_pkg", &field, &format!(r#""pkg_hash":"{to}""#)).err(),
            Some(Error::InvalidValue),
            "{to}"
        );
    }
    // A key of the right length that is not a compressed point's encoding.
    for name in ["create_session", "revoke_session"] {
        let doc = case(&v, name);
        let (head, tail) = doc
            .split_once(r#""@type":"/tm.PubKeySecp256k1","value":""#)
            .unwrap();
        let (_, tail) = tail.split_once('"').unwrap();
        for prefix in [0x04u8, 0x00, 0x01] {
            let mut key = [0x11u8; 33];
            key[0] = prefix;
            let doc = format!(
                r#"{head}"@type":"/tm.PubKeySecp256k1","value":"{}"{tail}"#,
                base64(&key)
            );
            assert_eq!(
                parse(&v.address, &doc).err(),
                Some(Error::InvalidEncoding),
                "{name} {prefix:#x}"
            );
        }
        // Base64 of another length than 33 bytes take, the empty one included.
        for text in ["", &good_key()[..40], &format!("{}AAAA", good_key())] {
            let doc = format!(r#"{head}"@type":"/tm.PubKeySecp256k1","value":"{text}"{tail}"#);
            assert_eq!(
                parse(&v.address, &doc).err(),
                Some(Error::InvalidEncoding),
                "{name} {text}"
            );
        }
        // Base64 with a character outside its alphabet, at the same length.
        let good = base64(&[0x02; 33]);
        for bad in ['!', '=', '-', '_'] {
            let mut text: Vec<char> = good.chars().collect();
            text[10] = bad;
            let text: String = text.into_iter().collect();
            let doc = format!(r#"{head}"@type":"/tm.PubKeySecp256k1","value":"{text}"{tail}"#);
            assert_eq!(
                parse(&v.address, &doc).err(),
                Some(Error::InvalidEncoding),
                "{name} {bad}"
            );
        }
        for prefix in [0x02u8, 0x03] {
            let mut key = [0x11u8; 33];
            key[0] = prefix;
            let doc = format!(
                r#"{head}"@type":"/tm.PubKeySecp256k1","value":"{}"{tail}"#,
                base64(&key)
            );
            assert!(parse(&v.address, &doc).is_ok(), "{name} {prefix:#x}");
        }
    }
}

#[test]
fn a_transaction_message_has_no_second_type() {
    let v = vectors();
    let tag = r#""@type":"/bank.MsgSend","#;
    let doc = case(&v, "send").replacen(tag, &format!(r#"{tag}"type":"sign/MsgSignData","#), 1);
    let closes = doc.find(r#""type":"sign"#).unwrap() + r#""type""#.len();
    let signer: [u8; encoding::ADDRESS_LEN] = v.address.as_bytes().try_into().unwrap();
    let mut p = Parser::<HostHashes>::new(signer);
    assert_eq!(p.feed(&doc.as_bytes()[..closes - 1]), Ok(()));
    assert_eq!(
        p.feed(&doc.as_bytes()[closes - 1..closes]),
        Err(Error::UnknownKey)
    );
}

#[test]
fn the_fields_a_file_adds_are_counted_when_its_name_closes() {
    let v = vectors();
    // A call of 35 arguments fills 40 fields; a deployment's type, warning
    // and deposit make 43; one file of `imports` imports adds one more each.
    let call = case(&v, "call");
    let start = call.find("\"msgs\":[").unwrap() + "\"msgs\":[".len();
    let end = call.find("],\"sequence\"").unwrap();
    let args = vec![r#""a""#; 35].join(",");
    let call_msg = call[start..end].replacen(
        r#""args":["1","Hello","World"]"#,
        &format!(r#""args":[{args}]"#),
        1,
    );
    let deploy = case(&v, "addpkg");
    let deploy_msg = &deploy[deploy.find("\"msgs\":[").unwrap() + "\"msgs\":[".len()
        ..deploy.find("],\"sequence\"").unwrap()];
    let files = deploy_msg.find("\"files\":[").unwrap() + "\"files\":[".len();
    let files_end = deploy_msg.find("],\"name\":\"").unwrap();
    let doc_with = |imports: usize, addresses: &[&str]| {
        let mut body: String = (0..imports)
            .map(|i| format!("import \\\"i{i:02}\\\"\\n"))
            .collect();
        for address in addresses {
            body += &format!("var _ = \\\"{address}\\\"\\n");
        }
        format!(
            "{}{},{}{{\"body\":\"package hello\\n{}\",\"name\":\"a.gno\"}},{{\"body\":\"\",\"name\":\"gnomod.toml\"}}{}{}",
            &call[..start],
            call_msg,
            &deploy_msg[..files],
            body,
            &deploy_msg[files_end..],
            &call[end..]
        )
    };
    let fed = |doc: &str| {
        let closes = doc.find("\"name\":\"a.gno\"").unwrap() + "\"name\":\"a.gno\"".len();
        let signer: [u8; encoding::ADDRESS_LEN] = v.address.as_bytes().try_into().unwrap();
        let mut p = Parser::<HostHashes>::new(signer);
        p.feed(&doc.as_bytes()[..closes - 1]).unwrap();
        p.feed(&doc.as_bytes()[closes - 1..closes])
    };
    let doc = |imports: usize| doc_with(imports, &[]);
    // 43 + 14 imports + the file is 58, the most; one import more is not.
    assert_eq!(fed(&doc(14)), Ok(()));
    assert_eq!(fed(&doc(15)), Err(Error::ReviewTooLarge));
    // An address takes a field like an import, once however often it occurs.
    let (a, b) = (
        "g1jvelajgq7ue8ns4zjj32xvxwkazww89rf6cwuc",
        "g1cp40l329cp2w8xzgr5v8u2r7nxmjxgq6k0da9d",
    );
    assert_eq!(fed(&doc_with(14, &[a])), Err(Error::ReviewTooLarge));
    assert_eq!(fed(&doc_with(13, &[a])), Ok(()));
    assert_eq!(fed(&doc_with(13, &[a, a, a])), Ok(()));
    assert_eq!(fed(&doc_with(13, &[a, b])), Err(Error::ReviewTooLarge));
    // What a second file repeats takes no field, and what it adds does: 12
    // imports, an address and the first file make 57, and the second file 58.
    let two = |second: &str| {
        let first = doc_with(12, &[a]);
        let at = first
            .find(",{\"body\":\"\",\"name\":\"gnomod.toml\"}")
            .unwrap();
        let doc = format!(
            "{},{{\"body\":\"package hello\\n{}\",\"name\":\"b.gno\"}}{}",
            &first[..at],
            second,
            &first[at..]
        );
        let closes = doc.find("\"name\":\"b.gno\"").unwrap() + "\"name\":\"b.gno\"".len();
        let signer: [u8; encoding::ADDRESS_LEN] = v.address.as_bytes().try_into().unwrap();
        let mut p = Parser::<HostHashes>::new(signer);
        p.feed(&doc.as_bytes()[..closes - 1]).unwrap();
        p.feed(&doc.as_bytes()[closes - 1..closes])
    };
    assert_eq!(two(""), Ok(()));
    assert_eq!(two("import \\\"i00\\\"\\n"), Ok(()));
    assert_eq!(two(&format!("var _ = \\\"{a}\\\"\\n")), Ok(()));
    assert_eq!(two("import \\\"zz\\\"\\n"), Err(Error::ReviewTooLarge));
    assert_eq!(
        two(&format!("var _ = \\\"{b}\\\"\\n")),
        Err(Error::ReviewTooLarge)
    );
    // One import fewer leaves a slot for the module file. With all 58
    // spoken for, the package's own name is one too many, at the quote that
    // closes it.
    let full = doc(13);
    let name = full.find("],\"name\":\"hello\"").unwrap() + "],\"name\":\"hello\"".len();
    let signer: [u8; encoding::ADDRESS_LEN] = v.address.as_bytes().try_into().unwrap();
    let mut p = Parser::<HostHashes>::new(signer);
    assert_eq!(p.feed(&full.as_bytes()[..name - 1]), Ok(()));
    assert_eq!(
        p.feed(&full.as_bytes()[name - 1..name]),
        Err(Error::ReviewTooLarge)
    );
    assert_eq!(MAX_REVIEW_FIELDS, 58);
}
