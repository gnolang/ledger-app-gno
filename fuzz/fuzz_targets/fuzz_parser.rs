//! Feeds arbitrary bytes to the sign-doc parser.
//!
//! Input: one control byte giving how many chunk sizes follow, those sizes,
//! then the payload. Checks that parsing never panics, that the result does not
//! depend on how the payload is chunked, and that anything accepted is a
//! canonical gno sign doc whose review stays within the device's limits and
//! shows only printable ASCII. An off-chain proof must also be the sign-data
//! document and nothing more.

#![no_main]

use app_gno_fuzz::{chunks, go_json, SIGNER};
use host_tests::tx::{Error, Parser, Review, MAX_REVIEW_BYTES, MAX_REVIEW_FIELDS};
use host_tests::HostHashes;
use libfuzzer_sys::fuzz_target;

type Outcome = Result<(Vec<(String, String)>, [bool; 3]), Error>;

fn parse(parts: &[&[u8]]) -> Result<Review, Error> {
    let mut p = Parser::<HostHashes>::new(*SIGNER);
    for part in parts {
        p.feed(part)?;
    }
    p.finish()
}

fn outcome(r: &Result<Review, Error>) -> Outcome {
    r.as_ref()
        .map(|r| {
            let fields = r
                .fields
                .iter()
                .map(|f| (f.name.to_string(), f.value.clone()))
                .collect();
            (fields, [r.blind, r.runs_code, r.off_chain])
        })
        .map_err(|e| *e)
}

/// A review marked off-chain is of a document that can be no transaction:
/// every root field but the chain ID fixed, and one `sign/MsgSignData`
/// message whose fields are the ones shown.
fn assert_off_chain_proof(value: &serde_json::Value, review: &Review, signer: &str) {
    assert!(!review.blind && !review.runs_code);
    for (key, fixed) in [("account_number", "0"), ("sequence", "0"), ("memo", "")] {
        assert_eq!(value[key].as_str(), Some(fixed), "{key} is not fixed");
    }
    assert_eq!(value["fee"]["gas"].as_str(), Some("0"));
    assert_eq!(value["fee"]["amount"].as_array().map(Vec::len), Some(0));
    let msgs = value["msgs"].as_array().expect("no messages");
    assert_eq!(msgs.len(), 1, "a proof with other messages");
    assert_eq!(msgs[0]["type"].as_str(), Some("sign/MsgSignData"));
    assert!(msgs[0].get("@type").is_none());
    let proof = &msgs[0]["value"];
    assert_eq!(proof["signer"].as_str(), Some(signer));

    let names: Vec<&str> = review.fields.iter().map(|f| f.name.as_ref()).collect();
    assert_eq!(
        names,
        ["Type", "Origin", "Purpose", "Chain ID", "Signer", "Message"]
    );
    // The origin and the purpose are ASCII without a backslash, so they are
    // shown as they are.
    assert_eq!(
        proof["origin"].as_str(),
        Some(review.fields[1].value.as_str())
    );
    assert_eq!(
        proof["purpose"].as_str(),
        Some(review.fields[2].value.as_str())
    );
    assert_eq!(review.fields[4].value, signer);
    let text = proof["data"].as_str().expect("no text");
    assert!(
        !text.is_empty()
            && text
                .chars()
                .all(|c| c == '\n' || !(c.is_control() || c == '\u{2028}' || c == '\u{2029}')),
        "text with a control character"
    );
}

fuzz_target!(|data: &[u8]| {
    let Some((&n, rest)) = data.split_first() else {
        return;
    };
    let n = (n as usize % 8).min(rest.len());
    let (sizes, doc) = rest.split_at(n);

    let whole = parse(&[doc]);
    let chunked = parse(&chunks(doc, sizes));
    assert_eq!(
        outcome(&whole),
        outcome(&chunked),
        "result depends on chunking"
    );

    let Ok(review) = whole else {
        return;
    };
    assert!(review.fields.len() <= MAX_REVIEW_FIELDS);
    let bytes: usize = review
        .fields
        .iter()
        .map(|f| f.name.len() + f.value.len() + 2)
        .sum();
    assert!(bytes <= MAX_REVIEW_BYTES, "review of {bytes} bytes");
    for f in &review.fields {
        assert!(
            f.name
                .bytes()
                .chain(f.value.bytes())
                .all(|b| (0x20..0x7f).contains(&b)),
            "unprintable review text in {:?}",
            f.name
        );
    }
    assert!(!review.blind || review.runs_code, "blind payload not gated");

    let value: serde_json::Value =
        serde_json::from_slice(doc).expect("accepted payload is not JSON");
    let signer = std::str::from_utf8(SIGNER).unwrap();
    if review.off_chain {
        assert_off_chain_proof(&value, &review, signer);
    } else {
        assert_eq!(review.fields[0].name, "Sequence");
        assert_eq!(
            value["sequence"].as_str(),
            Some(review.fields[0].value.as_str()),
            "shown sequence differs from the payload's"
        );
        assert_eq!(review.fields[1].name, "Signer");
        assert_eq!(review.fields[1].value, signer);
        for msg in value["msgs"].as_array().expect("no messages") {
            assert!(
                msg.get("@type").is_some(),
                "transaction message without @type"
            );
        }
    }
    let mut canonical = String::new();
    go_json(&value, &mut canonical);
    assert_eq!(
        canonical.as_bytes(),
        doc,
        "accepted payload is not canonical"
    );
});
