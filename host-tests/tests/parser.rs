use host_tests::tx::{encoding, Error, Parser, Review};
use host_tests::HostHashes;
use serde_json::Value;
use sha2::{Digest, Sha256};

struct Vectors {
    address: String,
    /// The address gno derives for the key the session vectors delegate to.
    session_key_address: String,
    pubkey: Vec<u8>,
    cases: Vec<(String, String)>,
}

fn vectors() -> Vectors {
    let raw = include_str!("../../tests/vectors/sign_docs.json");
    let v: Value = serde_json::from_str(raw).unwrap();
    Vectors {
        address: v["address"].as_str().unwrap().to_owned(),
        session_key_address: v["session_key_address"].as_str().unwrap().to_owned(),
        pubkey: hex(v["pubkey"].as_str().unwrap()),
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

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn signer(address: &str) -> [u8; encoding::ADDRESS_LEN] {
    address.as_bytes().try_into().unwrap()
}

fn parse_chunked(address: &str, doc: &[u8], chunk: usize) -> Result<Review, Error> {
    let mut p = Parser::<HostHashes>::new(signer(address));
    for c in doc.chunks(chunk) {
        p.feed(c)?;
    }
    p.finish()
}

fn parse(address: &str, doc: &str) -> Result<Review, Error> {
    parse_chunked(address, doc.as_bytes(), 255)
}

/// A transaction's review without its leading Sequence and Signer fields,
/// which every such review starts with (see
/// `every_transaction_review_starts_with_sequence_and_signer`).
fn transaction_fields(r: &Review) -> Vec<(String, String)> {
    assert_eq!(r.fields[0].name, "Sequence");
    assert_eq!(r.fields[1].name, "Signer");
    r.fields[2..]
        .iter()
        .map(|f| (f.name.to_string(), f.value.clone()))
        .collect()
}

fn case(v: &Vectors, name: &str) -> String {
    v.cases.iter().find(|(n, _)| n == name).unwrap().1.clone()
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

/// The fingerprint as docs/APDU.md defines it, computed independently of the
/// parser from the decoded payload.
fn reference_fingerprint(doc: &str) -> String {
    let v: Value = serde_json::from_str(doc).unwrap();
    let files = v["msgs"][0]["package"]["files"].as_array().unwrap();
    let mut h = Sha256::new();
    for f in files {
        let name = f["name"].as_str().unwrap().as_bytes();
        let body = f["body"].as_str().unwrap().as_bytes();
        h.update((name.len() as u32).to_be_bytes());
        h.update(name);
        h.update(Sha256::digest(body));
    }
    h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

#[test]
fn derived_address_matches_gno() {
    let v = vectors();
    use host_tests::tx::Hashes;
    let addr = encoding::encode_address(&HostHashes::hash160(&v.pubkey));
    assert_eq!(std::str::from_utf8(&addr).unwrap(), v.address);
    encoding::validate_address(v.address.as_bytes()).unwrap();
}

#[test]
fn every_vector_parses_the_same_however_it_is_chunked() {
    let v = vectors();
    for (name, doc) in &v.cases {
        let all = |r: &Review| -> (Vec<(String, String)>, [bool; 3]) {
            let fields = r
                .fields
                .iter()
                .map(|f| (f.name.to_string(), f.value.clone()))
                .collect();
            (fields, [r.blind, r.runs_code, r.off_chain])
        };
        // The baseline is the document fed in one piece.
        let whole = all(&parse_chunked(&v.address, doc.as_bytes(), doc.len())
            .unwrap_or_else(|e| panic!("{name}: {e:?}")));
        for chunk in [1, 2, 3, 7, 64, 255] {
            let r = parse_chunked(&v.address, doc.as_bytes(), chunk)
                .unwrap_or_else(|e| panic!("{name} chunk {chunk}: {e:?}"));
            assert_eq!(all(&r), whole, "{name} chunk {chunk}");
        }
    }
}

#[test]
fn send_review() {
    let v = vectors();
    let r = parse(&v.address, &case(&v, "send")).unwrap();
    assert!(!r.blind);
    assert_eq!(
        transaction_fields(&r),
        pairs(&[
            ("Type", "Send"),
            ("To", "g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5"),
            ("Amount", "1.234567 GNOT"),
            ("Fee", "0.001 GNOT"),
            ("Gas limit", "100000"),
            ("Chain ID", "test-chain"),
        ])
    );
}

#[test]
fn memo_is_shown_before_the_fee() {
    let v = vectors();
    let r = parse(&v.address, &case(&v, "send_memo")).unwrap();
    assert_eq!(
        transaction_fields(&r),
        pairs(&[
            ("Type", "Send"),
            ("To", "g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5"),
            ("Amount", "0.000001 GNOT"),
            ("Memo", "thanks"),
            ("Fee", "0.001 GNOT"),
            ("Gas limit", "100000"),
            ("Chain ID", "test-chain"),
        ])
    );
}

#[test]
fn call_review() {
    let v = vectors();
    let r = parse(&v.address, &case(&v, "call")).unwrap();
    assert_eq!(
        transaction_fields(&r)[..7],
        pairs(&[
            ("Type", "Call realm"),
            ("Realm", "gno.land/r/demo/boards"),
            ("Function", "CreateThread"),
            ("Arg 1", "1"),
            ("Arg 2", "Hello"),
            ("Arg 3", "World"),
            ("Send", "None"),
        ])[..]
    );
    assert_eq!(
        transaction_fields(&r)[7],
        ("Max deposit".into(), "Chain default".into())
    );

    let r = parse(&v.address, &case(&v, "call_send_no_args")).unwrap();
    let f = transaction_fields(&r);
    assert!(f.contains(&("Send".into(), "0.000005 GNOT".into())));
    assert!(f.contains(&("Max deposit".into(), "0.000007 GNOT".into())));
    assert!(!f.iter().any(|(n, _)| n.starts_with("Arg")));
}

#[test]
fn multiple_messages_are_numbered() {
    let v = vectors();
    let r = parse(&v.address, &case(&v, "two_msgs")).unwrap();
    let names: Vec<_> = transaction_fields(&r).into_iter().map(|(n, _)| n).collect();
    assert_eq!(
        &names[..6],
        ["Message 1", "To", "Amount", "Message 2", "To", "Amount"]
    );

    // Each message keeps its own values, in the payload's order.
    let first = "g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5";
    let second = "g1jvelajgq7ue8ns4zjj32xvxwkazww89rf6cwuc";
    let doc = case(&v, "two_msgs");
    let at = doc.rfind(first).unwrap();
    let doc = format!("{}{}{}", &doc[..at], second, &doc[at + first.len()..]);
    let f = transaction_fields(&parse(&v.address, &doc).unwrap());
    assert_eq!(
        f[..6],
        pairs(&[
            ("Message 1", "Send"),
            ("To", first),
            ("Amount", "0.000001 GNOT"),
            ("Message 2", "Send"),
            ("To", second),
            ("Amount", "0.000002 GNOT"),
        ])[..]
    );
}

#[test]
fn each_package_of_a_transaction_has_its_own_fingerprint() {
    let v = vectors();
    let doc = case(&v, "run");
    let start = doc.find("\"msgs\":[").unwrap() + "\"msgs\":[".len();
    let end = doc.find("],\"sequence\"").unwrap();
    let other = doc[start..end].replacen("\"body\":\"", "\"body\":\"// other\\n", 1);
    assert_ne!(other, doc[start..end]);
    let two = format!("{},{}{}", &doc[..end], other, &doc[end..]);
    let decoded: Value = serde_json::from_str(&two).unwrap();
    let expected: Vec<String> = (0..2)
        .map(|i| {
            let mut h = Sha256::new();
            for f in decoded["msgs"][i]["package"]["files"].as_array().unwrap() {
                let name = f["name"].as_str().unwrap().as_bytes();
                h.update((name.len() as u32).to_be_bytes());
                h.update(name);
                h.update(Sha256::digest(f["body"].as_str().unwrap().as_bytes()));
            }
            h.finalize().iter().map(|b| format!("{b:02x}")).collect()
        })
        .collect();
    assert_ne!(expected[0], expected[1]);
    let r = parse(&v.address, &two).unwrap();
    let shown: Vec<&str> = r
        .fields
        .iter()
        .filter(|f| f.name == "Fingerprint")
        .map(|f| f.value.as_str())
        .collect();
    assert_eq!(shown, expected);
    // Each follows its own message's label.
    let order: Vec<&str> = r
        .fields
        .iter()
        .filter(|f| f.name.starts_with("Message ") || f.name == "Fingerprint")
        .map(|f| f.name.as_ref())
        .collect();
    assert_eq!(
        order,
        ["Message 1", "Fingerprint", "Message 2", "Fingerprint"]
    );
}

#[test]
fn a_signed_address_has_the_checksum_gno_writes() {
    // gno's decoder also takes a bech32m checksum, but gno never writes
    // one, so sign bytes that hold it are not the bytes a chain verifies.
    let v = vectors();
    let to = "g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5";
    let doc = case(&v, "send");
    assert_eq!(doc.matches(to).count(), 1);
    assert_eq!(
        parse(&v.address, &doc.replacen(to, &bech32m(to), 1)).err(),
        Some(Error::InvalidAddress)
    );
    assert_eq!(
        parse(
            &v.address,
            &doc.replacen(&v.address, &bech32m(&v.address), 1)
        )
        .err(),
        Some(Error::SignerMismatch)
    );
    // The prefix is `g1`, both characters.
    for prefix in ["g0", "a1", "G1"] {
        let other = format!("{prefix}{}", &to[2..]);
        assert_eq!(
            parse(&v.address, &doc.replacen(to, &other, 1)).err(),
            Some(Error::InvalidAddress),
            "{prefix}"
        );
    }
}

#[test]
fn highlights_are_cut_across_files_as_within_one() {
    let v = vectors();
    // `tipjar.gno`, read after `render.gno`, imports three paths and names
    // two addresses, the signer's last.
    let theirs = ["chain/banker", "chain/runtime", "gno.land/p/nt/ufmt/v0"];
    let treasurer = "g1jvelajgq7ue8ns4zjj32xvxwkazww89rf6cwuc";
    let me = format!("{} (you)", v.address);
    let warned =
        |f: &[(String, String)], text: &str| f.iter().any(|(n, val)| n == "Warning" && val == text);
    let render = |imports: &[String], addresses: &[String]| {
        let mut body = String::from("package tipjar\\n");
        for path in imports {
            body += &format!("import \\\"{path}\\\"\\n");
        }
        for address in addresses {
            body += &format!("var _ = \\\"{address}\\\"\\n");
        }
        let f = package_fields(&v.address, &with_render_body(&v, &body));
        let of = |name: &str| -> Vec<String> {
            f.iter()
                .filter(|(n, _)| n == name)
                .map(|(_, val)| val.clone())
                .collect()
        };
        (
            of("Import"),
            warned(&f, "Over 16 imports, not all shown"),
            of("Address in code"),
            warned(&f, "Over 8 addresses in code, not all shown"),
        )
    };
    let own: Vec<String> = (1..=14).map(|i| format!("i{i:02}")).collect();
    let made: Vec<String> = (1..=7u8)
        .map(|i| String::from_utf8(encoding::encode_address(&[i; 20]).to_vec()).unwrap())
        .collect();

    // Thirteen imports and six addresses leave room for the second file's.
    let (imports, more_imports, addresses, more_addresses) = render(&own[..13], &made[..6]);
    assert_eq!(
        imports,
        [&own[..13], &theirs.map(String::from)[..]].concat()
    );
    assert_eq!(
        addresses,
        [&made[..6], &[treasurer.to_string(), me.clone()][..]].concat()
    );
    assert!(!more_imports && !more_addresses);

    // One more of each, and the second file's last import and address are
    // cut, with a warning each.
    let (imports, more_imports, addresses, more_addresses) = render(&own[..14], &made[..7]);
    assert_eq!(
        imports,
        [&own[..14], &theirs.map(String::from)[..2]].concat()
    );
    assert_eq!(
        addresses,
        [&made[..7], &[treasurer.to_string()][..]].concat()
    );
    assert!(more_imports && more_addresses);

    // When the extra one is the second file's own, it is found again, not
    // cut, and nothing is announced.
    let repeated_imports = [&own[..13], &[theirs[2].to_string()][..]].concat();
    let repeated_addresses = [&made[..6], &[v.address.clone()][..]].concat();
    let (imports, more_imports, addresses, more_addresses) =
        render(&repeated_imports, &repeated_addresses);
    assert_eq!(
        imports,
        [&repeated_imports[..], &theirs.map(String::from)[..2]].concat()
    );
    assert_eq!(
        addresses,
        [&made[..6], &[me.clone(), treasurer.to_string()][..]].concat()
    );
    assert!(!more_imports && !more_addresses);
}

#[test]
fn a_comma_is_followed_by_another_element() {
    let v = vectors();
    let doc = case(&v, "send");
    for before in ["}],\"sequence\"", "],\"sequence\""] {
        let at = doc.find(before).unwrap();
        let bad = format!("{},{}", &doc[..at], &doc[at..]);
        let mut p = Parser::<HostHashes>::new(signer(&v.address));
        assert_eq!(p.feed(&bad.as_bytes()[..at + 1]), Ok(()), "{before}");
        assert_eq!(
            p.feed(&bad.as_bytes()[at + 1..at + 2]),
            Err(Error::Syntax),
            "{before}"
        );
    }
}

#[test]
fn enable_and_reject_package() {
    let v = vectors();
    let f = transaction_fields(&parse(&v.address, &case(&v, "enable_pkg")).unwrap());
    assert_eq!(
        f[..4],
        pairs(&[
            ("Type", "Approve package"),
            ("Package", "gno.land/r/demo/hello"),
            (
                "Package hash",
                "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
            ),
            ("Submitted at", "block 42"),
        ])[..]
    );
    let f = transaction_fields(&parse(&v.address, &case(&v, "reject_pkg")).unwrap());
    assert_eq!(
        f[..2],
        pairs(&[
            ("Type", "Reject package"),
            ("Package", "gno.land/r/demo/hello")
        ])[..]
    );

    let unpinned = case(&v, "enable_pkg").replace("\"pkg_height\":\"42\"", "\"pkg_height\":\"0\"");
    let f = transaction_fields(&parse(&v.address, &unpinned).unwrap());
    assert_eq!(
        f[1],
        (
            "Warning".into(),
            "Approval is not pinned to a submission".into()
        )
    );
    // Zero is no height, and is not shown as one.
    let height = f.iter().find(|(n, _)| n == "Submitted at").unwrap();
    assert_eq!(height.1, "Any block (not pinned)");
}

#[test]
fn sessions() {
    let v = vectors();
    let f = transaction_fields(&parse(&v.address, &case(&v, "create_session")).unwrap());
    // Derived by gno, not read back from the review.
    let session_key = v.session_key_address.clone();
    assert_ne!(session_key, v.address);
    assert_eq!(
        f[..6],
        pairs(&[
            ("Type", "Create session"),
            ("Session key", &session_key),
            (
                "Allowed",
                "vm/exec:gno.land/r/demo/boards and realms below it"
            ),
            ("Expires", "2027-01-01 00:00:00 UTC"),
            ("Spend limit", "5 GNOT"),
            ("Spend period", "86400 seconds"),
        ])[..]
    );

    let f = transaction_fields(&parse(&v.address, &case(&v, "create_session_minimal")).unwrap());
    assert_eq!(
        f[..7],
        pairs(&[
            ("Type", "Create session"),
            (
                "Warning",
                "Session may send coins, call any realm and run scripts"
            ),
            ("Warning", "Session never expires"),
            ("Session key", &session_key),
            ("Allowed", "*"),
            ("Expires", "Never"),
            ("Spend limit", "None (cannot spend your coins)"),
        ])[..]
    );

    let f = transaction_fields(&parse(&v.address, &case(&v, "revoke_session")).unwrap());
    assert_eq!(
        f[..2],
        pairs(&[("Type", "Revoke session"), ("Session key", &session_key)])[..]
    );
    let f = transaction_fields(&parse(&v.address, &case(&v, "revoke_all_sessions")).unwrap());
    assert_eq!(f[0], ("Type".into(), "Revoke all sessions".into()));
}

#[test]
fn package_messages_are_blind_with_fingerprint() {
    let v = vectors();
    for (name, title) in [("addpkg", "Deploy package"), ("run", "Run script")] {
        let doc = case(&v, name);
        let r = parse(&v.address, &doc).unwrap();
        assert!(r.blind, "{name}");
        let f = transaction_fields(&r);
        assert_eq!(f[0], ("Type".into(), title.into()));
        let fp = f.iter().find(|(n, _)| n == "Fingerprint").unwrap();
        assert_eq!(fp.1, reference_fingerprint(&doc), "{name}");
    }
    let f = transaction_fields(&parse(&v.address, &case(&v, "addpkg")).unwrap());
    assert_eq!(
        f[1..10],
        pairs(&[
            (
                "Warning",
                "Chain may charge a submission fee not shown here"
            ),
            ("Package", "gno.land/r/demo/hello"),
            ("Package name", "hello"),
            ("Imports", "None"),
            ("Addresses in code", "None found"),
            ("Files", "2"),
            ("File", "gnomod.toml (45 bytes)"),
            ("File", "hello.gno (77 bytes)"),
            ("Source size", "122 bytes"),
        ])[..]
    );
    let f = transaction_fields(&parse(&v.address, &case(&v, "run")).unwrap());
    assert_eq!(
        f[1],
        (
            "Warning".into(),
            "Script acts as your account. Max send limits transfers from your account".into()
        )
    );
}

/// The fields of a run's review from its send to its deposit cap, the
/// last of the message's own.
fn run_amounts(address: &str, doc: &str) -> Vec<(String, String)> {
    let f = transaction_fields(&parse(address, doc).unwrap());
    let start = f.iter().position(|(n, _)| n == "Send to self").unwrap();
    let end = f.iter().position(|(n, _)| n == "Max deposit").unwrap();
    f[start..=end].to_vec()
}

#[test]
fn run_shows_what_the_script_may_send() {
    let v = vectors();
    // amino leaves an empty cap out, and a running chain then lets the
    // script send none of the caller's coins.
    let without_max_send = case(&v, "run");
    assert!(!without_max_send.contains("max_send"));
    // A memo is the transaction's and no amount of the run.
    let with_memo = without_max_send.replacen(r#""memo":"""#, r#""memo":"note""#, 1);
    assert_ne!(with_memo, without_max_send);
    assert_eq!(
        run_amounts(&v.address, &with_memo),
        run_amounts(&v.address, &without_max_send)
    );
    assert!(!package_fields(&v.address, &with_memo).is_empty());
    assert_eq!(
        run_amounts(&v.address, &without_max_send),
        pairs(&[
            ("Send to self", "1 GNOT"),
            ("Max send", "None (cannot send your coins)"),
            ("Max deposit", "Chain default"),
        ])
    );
    assert_eq!(
        run_amounts(&v.address, &case(&v, "run_max_send")),
        pairs(&[
            ("Send to self", "None"),
            ("Max send", "0.25 GNOT"),
            ("Max deposit", "Chain default"),
        ])
    );
    let cap = r#""max_send":"250000ugnot""#;
    let with_cap = |to: &str| case(&v, "run_max_send").replacen(cap, to, 1);
    assert_eq!(
        run_amounts(&v.address, &with_cap(r#""max_send":"5foo,250000ugnot""#))[1],
        ("Max send".to_string(), "5 foo, 0.25 GNOT".to_string())
    );
    for (to, err) in [
        // Present but empty is not what amino writes.
        (r#""max_send":"""#, Error::InvalidCoins),
        (r#""max_send":"0ugnot""#, Error::InvalidCoins),
        (r#""max_send":"1ugnot,1foo""#, Error::InvalidCoins),
        (r#""max_send":["250000ugnot"]"#, Error::UnexpectedType),
    ] {
        assert_eq!(parse(&v.address, &with_cap(to)).err(), Some(err), "{to}");
    }
    // The cap belongs to scripts: no other message has one.
    let call = case(&v, "call").replacen(
        r#""max_deposit":"","#,
        r#""max_deposit":"","max_send":"1ugnot","#,
        1,
    );
    assert_eq!(parse(&v.address, &call).err(), Some(Error::UnknownKey));
    let addpkg =
        case(&v, "addpkg").replacen(r#","package":{"#, r#","max_send":"1ugnot","package":{"#, 1);
    assert_ne!(addpkg, case(&v, "addpkg"));
    assert_eq!(parse(&v.address, &addpkg).err(), Some(Error::UnknownKey));
}

/// tests/vectors/fingerprints.json is what the device shows for each package
/// vector. tools/fingerprint, the command users compare with, is tested
/// against the same file.
#[test]
fn fingerprints_match_the_host_command() {
    let v = vectors();
    let golden: Value =
        serde_json::from_str(include_str!("../../tests/vectors/fingerprints.json")).unwrap();
    let golden = golden.as_object().unwrap();
    let mut packages = 0;
    for (name, doc) in &v.cases {
        let r = parse(&v.address, doc).unwrap();
        let shown = r.fields.iter().find(|f| f.name == "Fingerprint");
        assert_eq!(shown.is_some(), golden.contains_key(name), "{name}");
        if let Some(field) = shown {
            packages += 1;
            assert_eq!(field.value, golden[name].as_str().unwrap(), "{name}");
            assert_eq!(field.value, reference_fingerprint(doc), "{name}");
        }
    }
    // Every golden entry names a vector that carries a package.
    assert_eq!(packages, golden.len());
    assert!(packages > 0);
}

/// The package fields of a single-message review, between the type and
/// the send, which a deployment labels `Send` and a script `Send to self`.
fn package_fields(address: &str, doc: &str) -> Vec<(String, String)> {
    let f = transaction_fields(&parse(address, doc).unwrap());
    let end = f
        .iter()
        .position(|(n, _)| n == "Send" || n == "Send to self")
        .unwrap();
    f[1..end].to_vec()
}

#[test]
fn package_review_highlights_executed_source() {
    let v = vectors();
    let doc = case(&v, "addpkg_highlights");
    let me = format!("{} (you)", v.address);
    // The README, the comment and the test file mention another address, and the
    // test file imports "testing"; none of them runs on chain.
    assert_eq!(
        package_fields(&v.address, &doc),
        pairs(&[
            (
                "Warning",
                "Chain may charge a submission fee not shown here"
            ),
            ("Package", "gno.land/r/demo/tipjar"),
            ("Package name", "tipjar"),
            ("Import", "strings"),
            ("Import", "chain/banker"),
            ("Import", "chain/runtime"),
            ("Import", "gno.land/p/nt/ufmt/v0"),
            (
                "Address in code",
                "g1jvelajgq7ue8ns4zjj32xvxwkazww89rf6cwuc"
            ),
            ("Address in code", &me),
            ("Files", "5"),
            ("File", "README.md (74 bytes)"),
            ("File", "gnomod.toml (46 bytes)"),
            ("File", "render.gno (97 bytes)"),
            ("File", "tipjar.gno (604 bytes)"),
            ("File", "tipjar_test.gno (132 bytes)"),
            ("Source size", "953 bytes"),
            (
                "Fingerprint",
                "fce878ea9dc0db953d1403ed93a7bbe4341e4871445e08b7b6b046bef38e2f1d"
            ),
        ])[..]
    );
    // Token state survives any chunking of the stream.
    for chunk in [1, 2, 3, 7, 64] {
        let r = parse_chunked(&v.address, doc.as_bytes(), chunk).unwrap();
        assert_eq!(
            transaction_fields(&r),
            transaction_fields(&parse(&v.address, &doc).unwrap())
        );
    }
}

#[test]
fn package_review_announces_what_it_cannot_list() {
    let v = vectors();
    let doc = case(&v, "addpkg_limits");
    let r = parse(&v.address, &doc).unwrap();
    let f = transaction_fields(&r);
    assert_eq!(
        f[1..4],
        pairs(&[
            (
                "Warning",
                "Chain may charge a submission fee not shown here"
            ),
            ("Warning", "Over 16 imports, not all shown"),
            ("Warning", "Over 8 addresses in code, not all shown"),
        ])[..]
    );
    let count = |name: &str| f.iter().filter(|(n, _)| n == name).count();
    assert_eq!(count("Import"), host_tests::tx::source::MAX_IMPORTS);
    assert_eq!(
        count("Address in code"),
        host_tests::tx::source::MAX_ADDRESSES
    );
    assert_eq!(count("File"), host_tests::tx::MAX_LISTED_FILES + 1);
    assert!(f.contains(&("Files".into(), "20".into())));
    assert!(f.contains(&("File".into(), "and 4 more".into())));

    // What is listed is what comes first, in order, read from the payload.
    let decoded: Value = serde_json::from_str(&doc).unwrap();
    let files = decoded["msgs"][0]["package"]["files"].as_array().unwrap();
    let source = files.iter().find(|f| f["name"] == "limits.gno").unwrap()["body"]
        .as_str()
        .unwrap();
    let quoted = |line: &str| line.split('"').nth(1).map(str::to_owned);
    let imports: Vec<String> = source
        .lines()
        .filter(|l| l.starts_with('\t'))
        .filter_map(quoted)
        .collect();
    let addresses: Vec<String> = source
        .lines()
        .filter(|l| l.starts_with("var a"))
        .filter_map(quoted)
        .collect();
    assert_eq!((imports.len(), addresses.len()), (17, 9));
    let shown = |name: &str| -> Vec<String> {
        f.iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .collect()
    };
    assert_eq!(shown("Import"), imports[..16]);
    assert_eq!(shown("Address in code"), addresses[..8]);
    let mut listed: Vec<String> = files[..16]
        .iter()
        .map(|f| {
            format!(
                "{} ({} bytes)",
                f["name"].as_str().unwrap(),
                f["body"].as_str().unwrap().len()
            )
        })
        .collect();
    listed.push("and 4 more".into());
    assert_eq!(shown("File"), listed);
}

/// Replaces the body of `render.gno` in the highlights vector.
fn with_render_body(v: &Vectors, body: &str) -> String {
    let doc = case(v, "addpkg_highlights");
    let start = doc
        .find("{\"body\":\"package tipjar\\n\\nimport \\\"strings")
        .unwrap()
        + 9;
    let end = start + doc[start..].find("\",\"name\":\"render.gno\"").unwrap();
    format!("{}{}{}", &doc[..start], body, &doc[end..])
}

/// A `g1` address spelt with a bech32m checksum (BIP-350), computed here
/// from the specification and not with the device's code.
fn bech32m(address: &str) -> String {
    const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const GENERATOR: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let data: Vec<u8> = address.as_bytes()[2..34]
        .iter()
        .map(|c| CHARSET.iter().position(|x| x == c).unwrap() as u8)
        .collect();
    // The expanded prefix "g", the data, and six zeros for the checksum.
    let mut values = vec![b'g' >> 5, 0, b'g' & 31];
    values.extend(&data);
    values.extend([0u8; 6]);
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = (chk & 0x1ff_ffff) << 5 ^ v as u32;
        for (i, g) in GENERATOR.iter().enumerate() {
            if top >> i & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk ^= 0x2bc8_30a3;
    let mut out = address[..34].to_string();
    for i in 0..6 {
        out.push(CHARSET[(chk >> (5 * (5 - i)) & 31) as usize] as char);
    }
    out
}

fn highlights(v: &Vectors, render_body: &str) -> (Vec<String>, Vec<String>) {
    let f = package_fields(&v.address, &with_render_body(v, render_body));
    let get = |name: &str| {
        f.iter()
            .filter(|(n, _)| n == name)
            .map(|(_, val)| val.clone())
            .collect::<Vec<_>>()
    };
    (get("Import"), get("Address in code"))
}

#[test]
fn source_scanner_resists_evasion() {
    let v = vectors();
    let treasurer = "g1jvelajgq7ue8ns4zjj32xvxwkazww89rf6cwuc";
    let me = format!("{} (you)", v.address);
    let base = ["chain/banker", "chain/runtime", "gno.land/p/nt/ufmt/v0"];
    let expect_imports = |extra: &[&str]| {
        let mut all: Vec<String> = extra.iter().map(|s| s.to_string()).collect();
        all.extend(base.iter().map(|s| s.to_string()));
        all
    };

    // An all-uppercase address is valid bech32 and is shown in lowercase.
    let upper = "g1cp40l329cp2w8xzgr5v8u2r7nxmjxgq6k0da9d".to_uppercase();
    let (_, addrs) = highlights(&v, &format!("package tipjar\\nvar x = \\\"{upper}\\\"\\n"));
    assert_eq!(addrs[0], "g1cp40l329cp2w8xzgr5v8u2r7nxmjxgq6k0da9d");
    // Mixed case is not an address, here or on chain.
    let mixed = "G1cp40l329cp2w8xzgr5v8u2r7nxmjxgq6k0da9d";
    let (_, addrs) = highlights(&v, &format!("package tipjar\\nvar x = \\\"{mixed}\\\"\\n"));
    assert_eq!(addrs, vec![treasurer.to_string(), me.clone()]);

    // Imports in every form; aliases are dropped, escapes are shown verbatim.
    let (imports, _) = highlights(
        &v,
        "package tipjar\\nimport . \\\"a\\\"\\nimport _ `b`\\nimport (/* ) */ c \\\"c\\\"; \\\"\\\\x73td\\\")\\n",
    );
    assert_eq!(imports, expect_imports(&["a", "b", "c", "\\\\x73td"]));

    // Neither identifiers containing "import" nor the word in strings, runes
    // or comments open an import.
    let (imports, _) = highlights(
        &v,
        "package tipjar\\nvar importer, my_import, importé = 1, 2, 3\\nvar s = \\\"import\\\" + \\\"x\\\"\\nvar r = '\\\"'\\n// import \\\"y\\\"\\n",
    );
    assert_eq!(imports, expect_imports(&[]));

    // An address glued to other word characters is not an address.
    let (_, addrs) = highlights(
        &v,
        &format!(
            "package tipjar\\nvar x = \\\"x{}\\\"\\n",
            "g1cp40l329cp2w8xzgr5v8u2r7nxmjxgq6k0da9d"
        ),
    );
    assert_eq!(addrs, vec![treasurer.to_string(), me.clone()]);

    // In a string, an address stands alone beside punctuation of any script.
    // In code, non-ASCII letters make it part of a longer identifier.
    let found = "g1cp40l329cp2w8xzgr5v8u2r7nxmjxgq6k0da9d";
    for text in [
        format!("\u{2014}{found}\u{2014}"),
        format!("\u{201c}{found}\u{201d}"),
        format!("\u{e9}{found}"),
    ] {
        let (_, addrs) = highlights(&v, &format!("package tipjar\\nvar x = \\\"{text}\\\"\\n"));
        assert_eq!(addrs[0], found, "{text}");
        let (_, addrs) = highlights(&v, &format!("package tipjar\\nvar x = `{text}`\\n"));
        assert_eq!(addrs[0], found, "{text}");
    }
    let (_, addrs) = highlights(&v, &format!("package tipjar\\nvar \u{e9}{found} = 1\\n"));
    assert_eq!(addrs, vec![treasurer.to_string(), me.clone()]);
    // Whatever the bytes of the letter: U+0100 ends in the lowest of them.
    for letter in ['\u{100}', '\u{7ff}', '\u{4e00}', '\u{10000}'] {
        let (_, addrs) = highlights(&v, &format!("package tipjar\\nvar {letter}{found} = 1\\n"));
        assert_eq!(addrs, vec![treasurer.to_string(), me.clone()], "{letter:?}");
    }
    // A comment ends at `*/` and nowhere else.
    for comment in [
        format!("/* a/ {found} */"),
        format!("/* * {found} */"),
        format!("/* ** / {found} */"),
        format!("/* /* {found} */"),
        format!("/*/ {found} */"),
        format!("// {found}"),
    ] {
        let (_, addrs) = highlights(&v, &format!("package tipjar\\n{comment}\\n"));
        assert_eq!(addrs, vec![treasurer.to_string(), me.clone()], "{comment}");
    }
    for after in ["/**/", "/***/", "/* a */", "/* a **/"] {
        let (_, addrs) = highlights(
            &v,
            &format!("package tipjar\\n{after} var x = `{found}`\\n"),
        );
        assert_eq!(addrs[0], found, "{after}");
    }

    // An escape in a string is one character, whose digits are not part of
    // the address beside it.
    for escape in ["x20", "040", "u0020", "U00000020", "n", "t"] {
        for text in [
            format!("\\\\{escape}{found}"),
            format!("{found}\\\\{escape}"),
        ] {
            let body = format!("package tipjar\\nvar x = \\\"{text}\\\"\\n");
            let (_, addrs) = highlights(&v, &body);
            assert_eq!(addrs[0], found, "{text}");
        }
        // A letter after the escape is still glued to the address.
        let body = format!("package tipjar\\nvar x = \\\"\\\\{escape}a{found}\\\"\\n");
        let (_, addrs) = highlights(&v, &body);
        assert_eq!(addrs, vec![treasurer.to_string(), me.clone()], "{escape}");
    }
    // An escape that stands for a word's character is part of the word: an
    // underscore glues, and a letter can be one of the address's own.
    let untouched = vec![treasurer.to_string(), me.clone()];
    let listed =
        |text: &str| highlights(&v, &format!("package tipjar\\nvar x = \\\"{text}\\\"\\n")).1;
    for glue in ["x5f", "137", "u005f", "U0000005f", "x41", "x31", "061"] {
        assert_eq!(listed(&format!("\\\\{glue}{found}")), untouched, "{glue}");
        assert_eq!(listed(&format!("{found}\\\\{glue}")), untouched, "{glue}");
    }
    for first in ["x67", "147", "u0067", "U00000067"] {
        let addrs = listed(&format!("\\\\{first}{}", &found[1..]));
        assert_eq!(addrs[0], found, "{first}");
    }
    assert_eq!(&found[..2], "g1");
    for one in ["x31", "061", "u0031"] {
        let addrs = listed(&format!("g\\\\{one}{}", &found[2..]));
        assert_eq!(addrs[0], found, "{one}");
    }
    // A code point beyond ASCII, or an escape cut short, ends the word.
    for other in [
        "u00e9",
        "U0001f600",
        "u0141",
        "U00000141",
        "U00010041",
        "xff",
        "377",
        "x4",
        "u00",
    ] {
        assert_eq!(listed(&format!("\\\\{other}{found}"))[0], found, "{other}");
    }
    for after in ["u0141", "U00000141"] {
        assert_eq!(listed(&format!("{found}\\\\{after}"))[0], found, "{after}");
    }
    // gno reads an address under either checksum, bech32 or bech32m. One
    // written with the latter is listed as gno itself would write it.
    let other_spelling = bech32m(found);
    assert_ne!(other_spelling, found);
    assert_eq!(&other_spelling[..34], &found[..34]);
    assert_eq!(listed(&other_spelling)[0], found);
    assert_eq!(listed(&other_spelling.to_uppercase())[0], found);
    assert_eq!(listed(&format!("{found} {other_spelling}"))[0], found);
    assert_eq!(listed(&format!("{found} {other_spelling}")).len(), 3);
    // The signer's own, so spelt, is theirs all the same, and comes first
    // here because this file is read before the one that names it.
    assert_eq!(
        listed(&bech32m(&v.address)),
        vec![me.clone(), treasurer.to_string()]
    );
    // Nor is one whose separator is not `1`.
    assert_eq!(listed(&format!("g0{}", &found[2..])), untouched);
    assert_eq!(listed(&format!("a1{}", &found[2..])), untouched);
    // A checksum that is neither is no address.
    let mut neither = found.to_string().into_bytes();
    neither[39] = if neither[39] == b'q' { b'p' } else { b'q' };
    assert_eq!(listed(core::str::from_utf8(&neither).unwrap()), untouched);
    // Go drops a carriage return from a raw string, so it splits nothing.
    let (half, rest) = found.split_at(20);
    let (_, addrs) = highlights(
        &v,
        &format!("package tipjar\\nvar x = `{half}\\r{rest}`\\n"),
    );
    assert_eq!(addrs[0], found);
    let (_, addrs) = highlights(
        &v,
        &format!("package tipjar\\nvar x = \\\"{half}\\\\r{rest}\\\"\\n"),
    );
    assert_eq!(addrs, untouched);
    // An import path too long to show refuses the transaction.
    assert_eq!(host_tests::tx::source::MAX_IMPORT_LEN, 128);
    let long = "p".repeat(host_tests::tx::source::MAX_IMPORT_LEN + 1);
    let doc = with_render_body(&v, &format!("package tipjar\\nimport \\\"{long}\\\"\\n"));
    assert_eq!(parse(&v.address, &doc).err(), Some(Error::ValueTooLong));
    // It is refused as the file's name closes, not when the package ends.
    let closes = doc.find("\"name\":\"render.gno\"").unwrap() + "\"name\":\"render.gno\"".len();
    let mut p = Parser::<HostHashes>::new(signer(&v.address));
    assert_eq!(p.feed(&doc.as_bytes()[..closes - 1]), Ok(()));
    assert_eq!(
        p.feed(&doc.as_bytes()[closes - 1..closes]),
        Err(Error::ValueTooLong)
    );
    // In a file the chain does not execute, it is of no consequence.
    let test_file = case(&v, "addpkg_highlights").replacen(
        "import \\\"testing\\\"",
        &format!("import \\\"{long}\\\""),
        1,
    );
    assert!(parse(&v.address, &test_file).is_ok());
    let fits = "p".repeat(host_tests::tx::source::MAX_IMPORT_LEN);
    let (imports, _) = highlights(&v, &format!("package tipjar\\nimport \\\"{fits}\\\"\\n"));
    assert_eq!(imports, expect_imports(&[&fits]));
}

fn expect_err(v: &Vectors, name: &str, from: &str, to: &str, err: Error) {
    let doc = case(v, name);
    assert!(doc.contains(from), "{name}: {from}");
    let bad = doc.replacen(from, to, 1);
    assert_eq!(
        parse(&v.address, &bad).err(),
        Some(err),
        "{name}: {from} -> {to}"
    );
}

#[test]
fn rejects_hostile_payloads() {
    let v = vectors();
    let me = v.address.as_str();
    let other = "g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5";

    // Structure.
    expect_err(
        &v,
        "send",
        "{\"account_number\"",
        "{ \"account_number\"",
        Error::Syntax,
    );
    expect_err(
        &v,
        "send",
        "\"sequence\":\"3\"}",
        "\"sequence\":3}",
        Error::Syntax,
    );
    expect_err(&v, "send", "\"memo\":\"\",", "", Error::MissingKey);
    expect_err(
        &v,
        "send",
        "\"memo\":\"\",",
        "\"memo\":\"\",\"memo\":\"\",",
        Error::UnknownKey,
    );
    expect_err(
        &v,
        "send",
        "\"chain_id\":\"test-chain\",",
        "\"chain_id\":\"test-chain\",\"extra\":\"x\",",
        Error::UnknownKey,
    );
    expect_err(
        &v,
        "send",
        "\"account_number\":\"7\",\"chain_id\":\"test-chain\"",
        "\"chain_id\":\"test-chain\",\"account_number\":\"7\"",
        Error::MissingKey,
    );
    expect_err(
        &v,
        "send",
        "\"sequence\":\"3\"",
        "\"sequence\":\"03\"",
        Error::InvalidNumber,
    );
    expect_err(
        &v,
        "send",
        "\"msgs\":[{",
        "\"msgs\":[],\"x\":[{",
        Error::MissingKey,
    );

    // Messages.
    expect_err(
        &v,
        "send",
        "/bank.MsgSend",
        "/bank.MsgMultiSend",
        Error::UnknownMessage,
    );
    expect_err(
        &v,
        "send",
        "{\"@type\":\"/bank.MsgSend\",",
        "{",
        Error::UnknownKey,
    );
    expect_err(
        &v,
        "send",
        &format!("\"from_address\":\"{me}\""),
        &format!("\"from_address\":\"{other}\""),
        Error::SignerMismatch,
    );
    expect_err(
        &v,
        "call",
        &format!("\"caller\":\"{me}\""),
        &format!("\"caller\":\"{other}\""),
        Error::SignerMismatch,
    );
    expect_err(
        &v,
        "send",
        other,
        "g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf6",
        Error::InvalidAddress,
    );
    expect_err(
        &v,
        "send",
        other,
        &other.to_uppercase(),
        Error::InvalidAddress,
    );
    expect_err(&v, "send", "1234567ugnot", "", Error::InvalidCoins);
    expect_err(&v, "send", "1234567ugnot", "-1ugnot", Error::InvalidCoins);
    expect_err(
        &v,
        "call",
        "\"args\":[\"1\",\"Hello\",\"World\"],",
        "\"args\":[],",
        Error::MissingKey,
    );
    expect_err(
        &v,
        "enable_pkg",
        "\"pkg_hash\":\"9f86",
        "\"pkg_hash\":\"9F86",
        Error::InvalidValue,
    );
    expect_err(
        &v,
        "create_session",
        "/tm.PubKeySecp256k1",
        "/tm.PubKeyEd25519",
        Error::InvalidValue,
    );
    expect_err(
        &v,
        "create_session",
        "\"spend_period\":\"86400\"",
        "\"spend_period\":\"0\"",
        Error::InvalidValue,
    );

    // Packages.
    expect_err(
        &v,
        "addpkg",
        "\"name\":\"gnomod.toml\"",
        "\"name\":\"zzz.toml\"",
        Error::UnsortedFiles,
    );
    expect_err(
        &v,
        "addpkg",
        "\"name\":\"hello\",",
        "\"info\":\"x\",\"name\":\"hello\",",
        Error::UnknownKey,
    );
    expect_err(
        &v,
        "addpkg",
        "\"value\":\"MPUserProd\"",
        "\"value\":\"MPStdlibAll\"",
        Error::InvalidValue,
    );

    // Truncation and trailing bytes.
    let send = case(&v, "send");
    assert_eq!(
        parse(me, &send[..send.len() - 1]).err(),
        Some(Error::Truncated)
    );
    assert_eq!(
        parse(me, &format!("{send} ")).err(),
        Some(Error::TrailingData)
    );
    assert_eq!(parse(me, "").err(), Some(Error::Truncated));
}

#[test]
fn display_escapes_unprintable_bytes() {
    let v = vectors();
    let doc = case(&v, "send_memo").replace("\"memo\":\"thanks\"", "\"memo\":\"a\\nb\\\\c\u{e9}\"");
    let f = transaction_fields(&parse(&v.address, &doc).unwrap());
    let memo = f.iter().find(|(n, _)| n == "Memo").unwrap();
    assert_eq!(memo.1, "a\\x0ab\\\\c\\xc3\\xa9");
}

#[test]
fn a_key_is_refused_at_the_byte_gno_would_escape() {
    // No key holds a character Go's encoder escapes, so the chunk that
    // brings one is refused, before the key closes.
    let v = vectors();
    let doc = case(&v, "send");
    let at = doc.find("\"memo\"").unwrap() + 2;
    for byte in [b'&', b'<', b'>', b'\\', 0x7f, 0xc3] {
        let mut p = Parser::<HostHashes>::new(signer(&v.address));
        assert_eq!(p.feed(&doc.as_bytes()[..at]), Ok(()));
        assert_eq!(p.feed(&[byte]), Err(Error::Syntax), "{byte:#x}");
    }
    let mut p = Parser::<HostHashes>::new(signer(&v.address));
    assert_eq!(p.feed(&doc.as_bytes()[..at]), Ok(()));
    assert_eq!(p.feed(b"e"), Ok(()));

    // A key holds 32 bytes; the 33rd is refused as it arrives.
    let mut p = Parser::<HostHashes>::new(signer(&v.address));
    assert_eq!(p.feed(&doc.as_bytes()[..at - 1]), Ok(()));
    assert_eq!(p.feed(&[b'k'; 32]), Ok(()));
    assert_eq!(p.feed(b"k"), Err(Error::UnknownKey));
}

#[test]
fn a_file_name_given_twice_is_refused_when_the_second_closes() {
    let v = vectors();
    for name in ["addpkg", "run"] {
        let doc = case(&v, name);
        let first = doc.find("\"files\":[").unwrap() + "\"files\":[".len();
        let body = first + "{\"body\":\"".len();
        let end = first + doc[first..].find("\"}").unwrap() + 2;
        // The same name again, on a file with another body.
        let again = format!("{}// again\\n{}", &doc[first..body], &doc[body..end]);
        let twice = format!("{},{}{}", &doc[..end], again, &doc[end..]);
        let closes = end + 1 + again.len() - 1;
        assert!(twice[..closes].ends_with('"'), "{name}");
        let mut p = Parser::<HostHashes>::new(signer(&v.address));
        assert_eq!(p.feed(&twice.as_bytes()[..closes - 1]), Ok(()), "{name}");
        assert_eq!(
            p.feed(&twice.as_bytes()[closes - 1..closes]),
            Err(Error::UnsortedFiles),
            "{name}"
        );
    }
}

#[test]
fn text_that_cannot_become_valid_is_refused_where_it_goes_wrong() {
    let v = vectors();
    let doc = case(&v, "send_memo");
    let memo = doc.find("\"memo\":\"").unwrap() + "\"memo\":\"".len();
    let rest = &doc[memo + "thanks".len()..];
    // The index of the first byte refused, None when all are taken. A
    // refusal is of the encoding, and what is taken ends up in the review.
    let fed = |bytes: &[u8]| {
        let mut p = Parser::<HostHashes>::new(signer(&v.address));
        p.feed(&doc.as_bytes()[..memo]).unwrap();
        for (at, b) in bytes.iter().enumerate() {
            if let Err(e) = p.feed(&[*b]) {
                assert_eq!(e, Error::InvalidEncoding, "{bytes:x?}");
                return Some(at);
            }
        }
        p.feed(rest.as_bytes()).unwrap();
        let review = p.finish().unwrap();
        let shown = &review
            .fields
            .iter()
            .find(|f| f.name == "Memo")
            .unwrap()
            .value;
        let decoded: Value = serde_json::from_slice(&[b"\"", bytes, b"\""].concat()).unwrap();
        let mut expected = String::new();
        encoding::push_display(&mut expected, decoded.as_str().unwrap().as_bytes());
        assert_eq!(*shown, expected, "{bytes:x?}");
        None
    };
    for (bytes, refused) in [
        // Valid characters, split anywhere.
        (&b"\xc3\xa9"[..], None),
        (&b"\xe0\xa0\x80"[..], None),
        (&b"\xed\x9f\xbf"[..], None),
        (&b"\xf0\x90\x80\x80"[..], None),
        (&b"\xf4\x8f\xbf\xbf"[..], None),
        // Overlong forms, surrogates and values past U+10FFFF: the second byte.
        (&b"\xe0\x80"[..], Some(1)),
        (&b"\xe0\x9f"[..], Some(1)),
        (&b"\xed\xa0"[..], Some(1)),
        (&b"\xf0\x8f"[..], Some(1)),
        (&b"\xf4\x90"[..], Some(1)),
        (&b"\xc3\x28"[..], Some(1)),
        (&b"\xc0"[..], Some(0)),
        (&b"\xf5"[..], Some(0)),
        // The line and paragraph separators, raw: their last byte.
        (&b"\xe2\x80\xa8"[..], Some(2)),
        (&b"\xe2\x80\xa9"[..], Some(2)),
        (&b"\xe2\x80\xa7"[..], None),
        (&b"\xe2\x80\xaa"[..], None),
        // Escapes gno writes.
        (&b"\\u0000"[..], None),
        (&b"\\u001f"[..], None),
        (&b"\\u0026"[..], None),
        (&b"\\u003c"[..], None),
        (&b"\\u003e"[..], None),
        (&b"\\u2028"[..], None),
        (&b"\\u2029"[..], None),
        // And prefixes of none: the first digit that rules them all out.
        (&b"\\uf"[..], Some(2)),
        (&b"\\u1"[..], Some(2)),
        (&b"\\u01"[..], Some(3)),
        (&b"\\u21"[..], Some(3)),
        (&b"\\u004"[..], Some(4)),
        (&b"\\u203"[..], Some(4)),
        (&b"\\u0041"[..], Some(4)),
        (&b"\\u0008"[..], Some(5)),
        (&b"\\u0009"[..], Some(5)),
        (&b"\\u000a"[..], Some(5)),
        (&b"\\u000c"[..], Some(5)),
        (&b"\\u000d"[..], Some(5)),
        (&b"\\u0022"[..], Some(5)),
        (&b"\\u005c"[..], Some(4)),
        (&b"\\u000b"[..], None),
        (&b"\\u202a"[..], Some(5)),
        // The short escapes gno writes, and the characters it never leaves raw.
        (&b"\\b"[..], None),
        (&b"\\t"[..], None),
        (&b"\\n"[..], None),
        (&b"\\f"[..], None),
        (&b"\\r"[..], None),
        (&b"\\\""[..], None),
        (&b"\\\\"[..], None),
        (&b"<"[..], Some(0)),
        (&b">"[..], Some(0)),
        (&b"&"[..], Some(0)),
        (&b"\x1f"[..], Some(0)),
        (&b"\x09"[..], Some(0)),
        (&b"\\u001F"[..], Some(5)),
    ] {
        assert_eq!(fed(bytes), refused, "{bytes:x?}");
    }
}

#[test]
fn spaces_a_screen_would_not_show_are_escaped() {
    let shown = |value: &str| {
        let mut out = String::new();
        encoding::push_display(&mut out, value.as_bytes());
        assert_eq!(
            encoding::display_len(value.as_bytes()),
            out.len(),
            "{value:?}"
        );
        out
    };
    for (value, expected) in [
        ("", ""),
        ("a b", "a b"),
        (" ", "\\x20"),
        ("  ", "\\x20\\x20"),
        ("   ", "\\x20\\x20\\x20"),
        (" a", "\\x20a"),
        ("a ", "a\\x20"),
        ("a  b", "a \\x20b"),
        ("a   b", "a \\x20\\x20b"),
        (" a b ", "\\x20a b\\x20"),
        ("a \\ b", "a \\\\ b"),
        ("a \u{e9}", "a \\xc3\\xa9"),
    ] {
        assert_eq!(shown(value), expected, "{value:?}");
    }
    // In a review: a call's arguments of one space and of two differ.
    let v = vectors();
    let args = r#""args":["1","Hello","World"]"#;
    let doc = case(&v, "call").replacen(args, r#""args":[" ","  ","a  b "]"#, 1);
    let f = transaction_fields(&parse(&v.address, &doc).unwrap());
    let arg = |n: &str| f.iter().find(|(name, _)| name == n).unwrap().1.clone();
    assert_eq!(arg("Arg 1"), "\\x20");
    assert_eq!(arg("Arg 2"), "\\x20\\x20");
    assert_eq!(arg("Arg 3"), "a \\x20b\\x20");
}

#[test]
fn every_message_is_signed_by_the_device_account() {
    // A second message from another address is refused, like a first.
    let v = vectors();
    let doc = case(&v, "two_msgs");
    let own = format!("\"from_address\":\"{}\"", v.address);
    assert_eq!(doc.matches(&own).count(), 2);
    let other = "\"from_address\":\"g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5\"";
    let second = doc.rfind(&own).unwrap();
    let changed = format!("{}{}{}", &doc[..second], other, &doc[second + own.len()..]);
    assert_eq!(
        parse(&v.address, &changed).err(),
        Some(Error::SignerMismatch)
    );
    assert_eq!(
        parse(&v.address, &doc.replacen(&own, other, 1)).err(),
        Some(Error::SignerMismatch)
    );
}

#[test]
fn rejects_oversized_values_instead_of_truncating() {
    let v = vectors();
    let long = "x".repeat(host_tests::tx::MAX_VALUE_LEN + 1);
    let doc = case(&v, "send_memo").replace("\"memo\":\"thanks\"", &format!("\"memo\":\"{long}\""));
    assert_eq!(parse(&v.address, &doc).err(), Some(Error::ValueTooLong));
}

#[test]
fn large_package_streams_in_bounded_memory() {
    let v = vectors();
    let body = "a".repeat(200_000);
    let small = case(&v, "run");
    let doc = small.replace(
        "\"body\":\"package main",
        &format!("\"body\":\"// {body}\\npackage main"),
    );
    // The comment went in, once: its bytes and those of "// " and "\n".
    assert_eq!(doc.len(), small.len() + body.len() + 5);
    let r = parse_chunked(&v.address, doc.as_bytes(), 250).unwrap();
    let fp = r.fields.iter().find(|f| f.name == "Fingerprint").unwrap();
    assert_eq!(fp.value, reference_fingerprint(&doc));
}

#[test]
fn encoding_helpers() {
    let mut s = String::new();
    encoding::write_amount(&mut s, 1_000_000, b"ugnot").unwrap();
    assert_eq!(s, "1 GNOT");
    assert_eq!(
        encoding::format_coins(b"5/gno.land/r/demo/foo:bar,10ugnot")
            .unwrap()
            .unwrap(),
        "5 /gno.land/r/demo/foo:bar, 0.00001 GNOT"
    );
    assert_eq!(encoding::format_utc(0), "1970-01-01 00:00:00 UTC");
    assert_eq!(encoding::format_utc(951_782_400), "2000-02-29 00:00:00 UTC");
    assert!(encoding::parse_u64(b"18446744073709551616").is_err());
    assert_eq!(
        encoding::parse_u64(b"18446744073709551615").unwrap(),
        u64::MAX
    );
    let mut out = [0u8; 3];
    assert!(encoding::decode_base64(b"AAAAAA==", &mut out).is_err());
    let mut out = [0u8; 4];
    encoding::decode_base64(b"AAAAAA==", &mut out).unwrap();
    let mut out = [0u8; 2];
    assert!(encoding::decode_base64(b"AAB=", &mut out).is_err());
    encoding::decode_base64(b"AAA=", &mut out).unwrap();
    // The text has exactly the length of what it fills, padding included,
    // and the padding is `=`.
    for short in [&b""[..], b"AAA", b"AAAAAAA="] {
        assert!(encoding::decode_base64(short, &mut out).is_err());
    }
    assert!(encoding::decode_base64(b"AAAA", &mut out).is_err());
    assert!(encoding::decode_base64(b"AAAB", &mut out).is_err());
    let mut one = [0u8; 1];
    encoding::decode_base64(b"AA==", &mut one).unwrap();
    assert!(encoding::decode_base64(b"AAA=", &mut one).is_err());
    assert!(encoding::decode_base64(b"AA=A", &mut one).is_err());
    assert!(encoding::decode_base64(b"AAAA", &mut one).is_err());
    // A number is digits and nothing else.
    for text in [
        &b"1a"[..],
        b"a1",
        b"1 ",
        b"+1",
        b"-1",
        b"1.0",
        b"0x1",
        b"1e3",
        b"/",
        b":",
    ] {
        assert_eq!(
            encoding::parse_u64(text),
            Err(Error::InvalidNumber),
            "{text:?}"
        );
    }
    assert_eq!(encoding::parse_u64(b"0"), Ok(0));
    assert_eq!(encoding::parse_u64(b"09"), Err(Error::InvalidNumber));
}

/// What the near-limit fixture costs the review, of MAX_REVIEW_BYTES.
const NEAR_LIMIT_BYTES: usize = 3060;

#[test]
fn review_near_memory_limit_fits() {
    // Mirrors near_limit_payload in the Ragger suite.
    let v = vectors();
    let dir = "very/long/import/path/for/limits";
    let near_limit = |padding: usize| {
        case(&v, "addpkg_limits")
            .replace(dir, &format!("{dir}{}", "/x".repeat(padding)))
            .replace(
                &format!("\"memo\":\"{}", "m".repeat(256)),
                &format!("\"memo\":\"{}", "m".repeat(455)),
            )
    };
    assert_eq!(
        parse(&v.address, &near_limit(30)).err(),
        Some(Error::ReviewTooLarge)
    );
    let r = parse(&v.address, &near_limit(5)).unwrap();
    let bytes: usize = r
        .fields
        .iter()
        .map(|f| f.name.len() + f.value.len() + 2)
        .sum();
    // The fixture the device suite signs: every field, and all but a few
    // bytes of the budget. tests/rules.rs lands on each limit exactly.
    assert_eq!(
        (r.fields.len(), bytes),
        (host_tests::tx::MAX_REVIEW_FIELDS, NEAR_LIMIT_BYTES)
    );
    const { assert!(host_tests::tx::MAX_REVIEW_BYTES - NEAR_LIMIT_BYTES < 16) };
}

#[test]
fn every_transaction_review_starts_with_sequence_and_signer() {
    let v = vectors();
    let mut transactions = 0;
    for (name, doc) in &v.cases {
        // `sequence` is the sign doc's last key.
        let (_, tail) = doc.rsplit_once("\"sequence\":\"").unwrap();
        let sequence = tail.strip_suffix("\"}").unwrap();
        let r = parse(&v.address, doc).unwrap();
        // An off-chain proof has no sequence; tests/signdata.rs covers it.
        if r.off_chain {
            continue;
        }
        transactions += 1;
        assert_eq!(r.fields[0].name, "Sequence", "{name}");
        assert_eq!(r.fields[0].value, sequence, "{name}");
        assert_eq!(r.fields[1].name, "Signer", "{name}");
        assert_eq!(r.fields[1].value, v.address, "{name}");
    }
    assert!(transactions >= 18, "{transactions}");
}

fn memo_doc(v: &Vectors, memo_json: &str) -> String {
    case(v, "send_memo").replace("\"memo\":\"thanks\"", &format!("\"memo\":\"{memo_json}\""))
}

#[test]
fn strings_must_be_encoded_as_gno_encodes_them() {
    let v = vectors();
    // gno's own rendering of every escaped class is accepted and displayed
    // byte for byte.
    let doc = case(&v, "memo_escapes");
    let decoded: Value = serde_json::from_str(&doc).unwrap();
    let mut expected = String::new();
    encoding::push_display(&mut expected, decoded["memo"].as_str().unwrap().as_bytes());
    let f = transaction_fields(&parse(&v.address, &doc).unwrap());
    assert_eq!(f.iter().find(|(n, _)| n == "Memo").unwrap().1, expected);

    // Other spellings of the same characters would be re-rendered differently
    // by gno, so the signature could never verify: refuse them.
    for memo in [
        "\\/",
        "\\u0041",
        "\\u001F",
        "\\u0008",
        "\\u000a",
        "\\ud83d\\ude00",
        "\\ufffd",
        "<",
        "&",
        "\u{2028}",
        "\u{1}",
    ] {
        assert_eq!(
            parse(&v.address, &memo_doc(&v, memo)).err(),
            Some(Error::InvalidEncoding),
            "{memo:?}"
        );
    }
    for memo in ["\\u001f", "\\b", "\\u003c", "\\u2029", "\u{e9}\u{1f600}"] {
        assert!(parse(&v.address, &memo_doc(&v, memo)).is_ok(), "{memo:?}");
    }

    // Raw bytes must be valid UTF-8: gno refuses to build a payload over
    // anything else.
    let base = memo_doc(&v, "MEMO");
    let at = base.find("MEMO").unwrap();
    for bad in [
        &[0xffu8][..],
        &[0xc0, 0x80],
        &[0xed, 0xa0, 0x80],
        &[0xe2, 0x82],
        &[0xf5, 0x80, 0x80, 0x80],
    ] {
        let mut doc = base.as_bytes()[..at].to_vec();
        doc.extend_from_slice(bad);
        doc.extend_from_slice(&base.as_bytes()[at + 4..]);
        for chunk in [1, 255] {
            assert_eq!(
                parse_chunked(&v.address, &doc, chunk).err(),
                Some(Error::InvalidEncoding),
                "{bad:x?} chunk {chunk}"
            );
        }
    }
}

#[test]
fn coins_must_be_valid_tm2_coins() {
    let v = vectors();
    let send = |amount: &str| case(&v, "send").replace("1234567ugnot", amount);
    for bad in [
        "0ugnot",
        "1ugnot,2ugnot",
        "1zzz,1ugnot",
        "01ugnot",
        "1ugnot,",
    ] {
        assert_eq!(
            parse(&v.address, &send(bad)).err(),
            Some(Error::InvalidCoins),
            "{bad}"
        );
    }
    let f = transaction_fields(&parse(&v.address, &send("1ugnot,2zzz")).unwrap());
    assert!(f.contains(&("Amount".into(), "0.000001 GNOT, 2 zzz".into())));
}

#[test]
fn fee_is_one_positive_coin() {
    let v = vectors();
    let coin = "{\"amount\":\"1000\",\"denom\":\"ugnot\"}";
    let zero = case(&v, "send").replace(coin, "{\"amount\":\"0\",\"denom\":\"ugnot\"}");
    assert_eq!(parse(&v.address, &zero).err(), Some(Error::InvalidCoins));
    let two = case(&v, "send").replace(coin, &format!("{coin},{coin}"));
    assert_eq!(parse(&v.address, &two).err(), Some(Error::InvalidCoins));

    // A second coin is refused as it opens, before any of it is read, so a
    // chunk that ends inside it is never acknowledged.
    let head = format!(
        "{{\"account_number\":\"7\",\"chain_id\":\"test-chain\",\"fee\":{{\"amount\":[{coin},"
    );
    let mut p = Parser::<HostHashes>::new(signer(&v.address));
    assert_eq!(p.feed(head.as_bytes()), Ok(()));
    assert_eq!(p.feed(b"{").err(), Some(Error::InvalidCoins));
}

#[test]
fn max_deposit_is_an_explicit_ugnot_cap_or_the_default() {
    let v = vectors();
    let call = case(&v, "call");
    assert!(call.contains("\"max_deposit\":\"\""));
    // gno ignores every denom but ugnot and falls back to the chain default,
    // so showing these as caps would misstate what the chain enforces.
    for bad in ["1foo", "0ugnot", "1ugnot,1zzz", "ugnot"] {
        let doc = call.replace(
            "\"max_deposit\":\"\"",
            &format!("\"max_deposit\":\"{bad}\""),
        );
        assert_eq!(
            parse(&v.address, &doc).err(),
            Some(Error::InvalidCoins),
            "{bad}"
        );
    }
    let doc = call.replace("\"max_deposit\":\"\"", "\"max_deposit\":\"2500000ugnot\"");
    let f = transaction_fields(&parse(&v.address, &doc).unwrap());
    assert!(f.contains(&("Max deposit".into(), "2.5 GNOT".into())));
}

#[test]
fn sessions_that_can_run_code_need_the_packages_setting() {
    let v = vectors();
    let r = parse(&v.address, &case(&v, "create_session_run")).unwrap();
    assert!(r.runs_code && !r.blind);
    let f = transaction_fields(&r);
    assert_eq!(
        f[..2],
        pairs(&[
            ("Type", "Create session"),
            ("Warning", "Session may run any script as you"),
        ])[..]
    );
    assert!(f.contains(&("Allowed".into(), "vm/run".into())));

    assert!(
        parse(&v.address, &case(&v, "create_session_minimal"))
            .unwrap()
            .runs_code
    );
    assert!(
        !parse(&v.address, &case(&v, "create_session"))
            .unwrap()
            .runs_code
    );
    for name in ["addpkg", "run"] {
        let r = parse(&v.address, &case(&v, name)).unwrap();
        assert!(r.runs_code && r.blind, "{name}");
    }
    for name in ["send", "call", "enable_pkg"] {
        assert!(
            !parse(&v.address, &case(&v, name)).unwrap().runs_code,
            "{name}"
        );
    }
}

#[test]
fn lifetime_spend_limit_is_a_warning() {
    let v = vectors();
    let doc = case(&v, "create_session").replace(",\"spend_period\":\"86400\"", "");
    let f = transaction_fields(&parse(&v.address, &doc).unwrap());
    assert!(f.contains(&("Warning".into(), "Spend limit never resets".into())));
    assert!(f.contains(&("Spend period".into(), "Lifetime (never resets)".into())));
}

/// An addpkg whose files are replaced by `names`, each with a tiny body.
fn addpkg_with_files(v: &Vectors, names: &[String]) -> String {
    let doc = case(v, "addpkg");
    let start = doc.find("\"files\":[").unwrap() + "\"files\":[".len();
    let end = doc.find("],\"name\":\"hello\"").unwrap();
    let files: Vec<String> = names
        .iter()
        .map(|n| format!("{{\"body\":\"package hello\\n\",\"name\":\"{n}\"}}"))
        .collect();
    format!("{}{}{}", &doc[..start], files.join(","), &doc[end..])
}

#[test]
fn file_names_are_charged_before_they_are_kept() {
    let v = vectors();
    // Sixteen listed names near gno's 256-byte limit exceed the review.
    let names: Vec<String> = (0..16)
        .map(|i| format!("{}f{i:02}.gno", "a".repeat(240)))
        .collect();
    assert_eq!(
        parse(&v.address, &addpkg_with_files(&v, &names)).err(),
        Some(Error::ReviewTooLarge)
    );
}

#[test]
fn errors_do_not_depend_on_chunking() {
    // Found by fuzz_parser: an over-long memo followed by an invalid byte.
    let v = vectors();
    let doc = memo_doc(
        &v,
        &format!("{}\u{1}", "m".repeat(host_tests::tx::MAX_VALUE_LEN + 10)),
    );
    for chunk in [1, 7, 255, doc.len()] {
        assert_eq!(
            parse_chunked(&v.address, doc.as_bytes(), chunk).err(),
            Some(Error::ValueTooLong),
            "chunk {chunk}"
        );
    }
}

/// A sink that takes anything, so that only the lexer's own limits refuse.
struct AnySink;

impl host_tests::tx::json::Sink for AnySink {
    fn begin_object(&mut self) -> Result<(), Error> {
        Ok(())
    }
    fn end_object(&mut self) -> Result<(), Error> {
        Ok(())
    }
    fn begin_array(&mut self) -> Result<(), Error> {
        Ok(())
    }
    fn end_array(&mut self) -> Result<(), Error> {
        Ok(())
    }
    fn key(&mut self, _: &[u8]) -> Result<(), Error> {
        Ok(())
    }
    fn begin_string(&mut self) -> Result<(), Error> {
        Ok(())
    }
    fn string_bytes(&mut self, _: &[u8]) -> Result<(), Error> {
        Ok(())
    }
    fn end_string(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

#[test]
fn the_lexer_stops_at_its_depth_and_key_length() {
    use host_tests::tx::json::Lexer;
    let lex = |doc: &str| {
        let mut lexer = Lexer::new();
        lexer
            .feed(doc.as_bytes(), &mut AnySink)
            .and_then(|()| lexer.finish())
    };
    // Eight containers deep, and the ninth refused as it opens.
    let nested = |depth: usize| {
        format!(
            "{{\"k\":{}\"v\"{}}}",
            "[".repeat(depth - 1),
            "]".repeat(depth - 1)
        )
    };
    assert_eq!(lex(&nested(8)), Ok(()));
    assert_eq!(lex(&nested(9)), Err(Error::TooDeep));
    let mut lexer = Lexer::new();
    let open = format!("{{\"k\":{}", "[".repeat(7));
    assert_eq!(lexer.feed(open.as_bytes(), &mut AnySink), Ok(()));
    assert_eq!(lexer.feed(b"[", &mut AnySink), Err(Error::TooDeep));
    // A container is closed by its own bracket.
    for doc in [
        r#"{"k":["v"}}"#,
        r#"{"k":{"k":"v"]}"#,
        r#"{"k":"v"]"#,
        r#"{"k":[]]"#,
    ] {
        assert_eq!(lex(doc), Err(Error::Syntax), "{doc}");
    }
    // A key of 32 bytes, and none of 33.
    let keyed = |len: usize| format!("{{\"{}\":\"v\"}}", "k".repeat(len));
    assert_eq!(lex(&keyed(32)), Ok(()));
    assert_eq!(lex(&keyed(33)), Err(Error::UnknownKey));
}
