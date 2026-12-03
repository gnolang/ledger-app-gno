//! Streaming parser for gno.land signature payloads.
//!
//! This module has no dependency on the device SDK: hashing is injected through
//! [`Hashes`], so the same code runs on the device and in host-side tests that
//! replay payloads rendered by upstream gno.

pub mod encoding;
pub mod json;
pub mod rules;
mod schema;
pub mod signdata;
pub mod source;

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use encoding::ADDRESS_LEN;
use json::{Lexer, Sink};
use schema::{Entry, Leaf, MessageKind, Node, Typed};
use source::{Findings, Scanner};

/// Longest string value kept in RAM for validation or display.
pub const MAX_VALUE_LEN: usize = 512;
/// Upper bound on the review's total text, which NBGL copies once more. With
/// `MAX_REVIEW_FIELDS`, sized so the largest review fits Nano X's 16 KiB heap.
pub const MAX_REVIEW_BYTES: usize = 3072;
pub const MAX_REVIEW_FIELDS: usize = 58;
pub const MAX_MESSAGES: usize = 8;
/// Files named in a package review; the rest are counted.
pub const MAX_LISTED_FILES: usize = 16;
const MAX_FILE_NAME_LEN: usize = 256;
const SCHEMA_DEPTH: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Syntax,
    Truncated,
    TrailingData,
    TooDeep,
    UnknownKey,
    MissingKey,
    UnexpectedType,
    UnknownMessage,
    InvalidAddress,
    InvalidNumber,
    InvalidCoins,
    InvalidEncoding,
    InvalidValue,
    SignerMismatch,
    ValueTooLong,
    ReviewTooLarge,
    TooManyMessages,
    UnsortedFiles,
}

/// A SHA-256 context.
pub trait Sha256 {
    fn new() -> Self;
    fn update(&mut self, data: &[u8]);
    fn finalize(self) -> [u8; 32];
}

/// The hash primitives the parser needs, supplied by the platform.
pub trait Hashes {
    type Sha256: Sha256;
    /// `RIPEMD160(SHA256(data))`, the tm2 address of a public key.
    fn hash160(data: &[u8]) -> [u8; 20];
}

pub struct ReviewField {
    /// Almost always a static label, so it costs no heap.
    pub name: Cow<'static, str>,
    pub value: String,
    /// Order within its message; see `rank` constants in `schema`.
    rank: u16,
}

/// What the user is shown before approving the signature.
pub struct Review {
    pub fields: Vec<ReviewField>,
    /// True when the payload carries source code that cannot be reviewed on
    /// the device (`m_addpkg`, `m_run`).
    pub blind: bool,
    /// True when signing grants the power to run arbitrary code as this
    /// account: package messages, and sessions allowed `vm/run` or `*`. Such
    /// payloads need the Packages setting.
    pub runs_code: bool,
    /// True for a sign-data document: a proof that the signer controls the
    /// address, which is no transaction and never reaches a chain.
    pub off_chain: bool,
}

impl Review {
    fn empty() -> Self {
        Review {
            fields: Vec::new(),
            blind: false,
            runs_code: false,
            off_chain: false,
        }
    }
}

const IMPORT_LABEL: &str = "Import";
const ADDRESS_LABEL: &str = "Address in code";
const FILE_LABEL: &str = "File";
const YOU_SUFFIX: &str = " (you)";
const GAS_LABEL: &str = "Gas limit";
/// Appended to a session's call entry, which gno also matches against every
/// realm below the one it names.
const SUBPATHS_SUFFIX: &str = " and realms below it";
/// Names holding an uppercase letter that one package may have. Only they
/// can differ from another name by case alone, which gno refuses.
const MAX_UPPERCASE_NAMES: usize = 16;
const NAME_DIGEST_LEN: usize = 8;
const FILE_SIZE_PREFIX: &str = " (";
const FILE_SIZE_SUFFIX: &str = " bytes)";

/// Review bytes a field costs: its label, its value and a separator each.
fn field_cost(name: &str, value_len: usize) -> usize {
    name.len() + value_len + 2
}

#[derive(Clone, Copy)]
enum Frame {
    Object {
        entries: &'static [Entry],
        next: usize,
        /// Set until the `@type` key of a typed object has been read.
        typed: Option<Typed>,
        scope: Scope,
    },
    Array {
        elem: &'static Node,
        count: usize,
        min: usize,
    },
}

/// Which object a frame is, where its end triggers work.
#[derive(Clone, Copy, PartialEq)]
enum Scope {
    Plain,
    Message,
    Package,
}

#[derive(Default)]
struct MessageState {
    kind: Option<MessageKind>,
    start: usize,
    arg_index: u16,
    allow_paths: usize,
    seen_max_send: bool,
    seen_spend_limit: bool,
    seen_spend_period: bool,
    /// The deployment targets a pure package, which can hold no coins.
    pure_package: bool,
}

struct PackageState<H: Hashes> {
    fingerprint: H::Sha256,
    body: Option<H::Sha256>,
    body_hash: [u8; 32],
    body_len: u64,
    /// Scans the body being read; its file name only follows the body.
    scanner: Option<Scanner>,
    /// The last body's findings, kept until its name says whether it executes.
    pending: Option<Findings>,
    found: Findings,
    listed: Vec<String>,
    /// Digests of the lowercased names that hold an uppercase letter.
    folded: Vec<[u8; NAME_DIGEST_LEN]>,
    prev_name: [u8; MAX_FILE_NAME_LEN],
    prev_name_len: usize,
    files: u32,
    bytes: u64,
    /// A file the chain executes was seen.
    executes: bool,
    /// The package's module file was seen.
    has_module: bool,
    /// The deprecated module file was seen, over the size gno parses.
    old_module_oversized: bool,
}

pub struct Parser<H: Hashes> {
    lexer: Lexer,
    stack: [Option<Frame>; SCHEMA_DEPTH],
    depth: usize,
    /// The node the next value must match.
    expect: Option<Node>,
    /// The leaf currently being read, if any.
    leaf: Option<Leaf>,
    value: Vec<u8>,
    signer: [u8; ADDRESS_LEN],

    review: Review,
    review_bytes: usize,
    messages: usize,
    message: MessageState,
    chain_id: String,
    chain_id_len: usize,
    /// Whether `account_number` is zero, as a sign-data document needs.
    account_zero: bool,
    fee: String,
    fee_amount: u64,
    gas: String,
    memo: String,
    sequence: String,
    package: Option<PackageState<H>>,
    /// Decoded bytes of the file names and bodies of every package so far,
    /// which a transaction cannot be smaller than.
    package_bytes: u64,
    /// Review fields the open package will add for the files read so far,
    /// which are kept aside until it closes.
    reserved_fields: usize,
}

impl<H: Hashes> Parser<H> {
    /// Starts parsing a payload that must be signed by `signer`.
    pub fn new(signer: [u8; ADDRESS_LEN]) -> Self {
        Parser {
            lexer: Lexer::new(),
            stack: [None; SCHEMA_DEPTH],
            depth: 0,
            expect: Some(Node::Obj(schema::SIGN_DOC)),
            leaf: None,
            value: Vec::new(),
            signer,
            review: Review::empty(),
            review_bytes: 0,
            messages: 0,
            message: MessageState::default(),
            chain_id: String::new(),
            chain_id_len: 0,
            account_zero: false,
            fee: String::new(),
            fee_amount: 0,
            gas: String::new(),
            memo: String::new(),
            sequence: String::new(),
            package: None,
            package_bytes: 0,
            reserved_fields: 0,
        }
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<(), Error> {
        let mut lexer = core::mem::take(&mut self.lexer);
        let result = lexer.feed(data, self);
        self.lexer = lexer;
        result
    }

    /// Completes parsing and returns what must be shown to the user. Takes
    /// `&mut self` so a boxed parser is never moved onto the stack.
    pub fn finish(&mut self) -> Result<Review, Error> {
        self.lexer.finish()?;
        if self.messages == 0 {
            return Err(Error::MissingKey);
        }
        if self.review.off_chain {
            self.finish_sign_data()?;
        } else {
            self.finish_transaction()?;
        }
        Ok(core::mem::replace(&mut self.review, Review::empty()))
    }

    /// Completes a sign-data review: after the origin and the purpose come the
    /// chain and the signing account, which the host picks through the
    /// derivation path, then the text, last because it is the longest. The
    /// document's other fields are fixed, so they are not shown.
    fn finish_sign_data(&mut self) -> Result<(), Error> {
        let text = self.review.fields.pop().ok_or(Error::Syntax)?;
        let chain_id = core::mem::take(&mut self.chain_id);
        self.push_charged(Cow::Borrowed("Chain ID"), chain_id, 0)?;
        let mut signer = String::new();
        encoding::push_display(&mut signer, &self.signer);
        self.push("Signer", signer, 0)?;
        self.review.fields.push(text);
        Ok(())
    }

    fn finish_transaction(&mut self) -> Result<(), Error> {
        if self.messages > 1 {
            // At most MAX_MESSAGES, so one digit: charged before the labels
            // are allocated.
            const NUMBERED: &str = "Message N";
            const _: () = assert!(MAX_MESSAGES < 10);
            let grown: usize = self
                .review
                .fields
                .iter()
                .filter(|f| f.rank == schema::rank::TYPE)
                .map(|f| NUMBERED.len() - f.name.len())
                .sum();
            self.charge(grown)?;
            let mut n = 0;
            for f in self.review.fields.iter_mut() {
                if f.rank == schema::rank::TYPE {
                    n += 1;
                    f.name = Cow::Owned(alloc::format!("Message {}", n));
                }
            }
        }
        // The sequence comes first, to tell transactions apart at a glance,
        // then the signer: the host picks the derivation path, so the user
        // must see which account a transaction spends from.
        let sequence = core::mem::take(&mut self.sequence);
        self.push_charged(Cow::Borrowed("Sequence"), sequence, 0)?;
        let mut signer = String::new();
        encoding::push_display(&mut signer, &self.signer);
        self.push("Signer", signer, 0)?;
        self.review.fields.rotate_right(2);
        // Sequence, memo, fee, gas and chain ID were charged when they were read.
        if !self.memo.is_empty() {
            let memo = core::mem::take(&mut self.memo);
            self.push_charged(Cow::Borrowed("Memo"), memo, 0)?;
        }
        let fee = core::mem::take(&mut self.fee);
        self.push_charged(Cow::Borrowed("Fee"), fee, 0)?;
        let gas = core::mem::take(&mut self.gas);
        self.push_charged(Cow::Borrowed(GAS_LABEL), gas, 0)?;
        let chain_id = core::mem::take(&mut self.chain_id);
        self.push_charged(Cow::Borrowed("Chain ID"), chain_id, 0)?;
        Ok(())
    }

    fn push(&mut self, name: &'static str, value: String, rank: u16) -> Result<(), Error> {
        self.push_field(Cow::Borrowed(name), value, rank)
    }

    fn push_field(
        &mut self,
        name: Cow<'static, str>,
        value: String,
        rank: u16,
    ) -> Result<(), Error> {
        self.charge(field_cost(&name, value.len()))?;
        self.push_charged(name, value, rank)
    }

    /// Pushes a field whose bytes were already charged with [`Self::charge`].
    fn push_charged(
        &mut self,
        name: Cow<'static, str>,
        mut value: String,
        rank: u16,
    ) -> Result<(), Error> {
        if self.review.fields.len() + self.reserved_fields >= MAX_REVIEW_FIELDS {
            return Err(Error::ReviewTooLarge);
        }
        // Values grow byte by byte; the review is held until approval.
        value.shrink_to_fit();
        self.review.fields.push(ReviewField { name, value, rank });
        Ok(())
    }

    /// Reserves review bytes for text about to be kept. Text whose length the
    /// payload sets is charged before it is rendered or stored, so a hostile
    /// payload hits `ReviewTooLarge` instead of exhausting the heap. Text of a
    /// fixed, small size is rendered first and charged as it is pushed.
    fn charge(&mut self, bytes: usize) -> Result<(), Error> {
        self.review_bytes += bytes;
        if self.review_bytes > MAX_REVIEW_BYTES {
            return Err(Error::ReviewTooLarge);
        }
        Ok(())
    }

    /// Charges, renders with [`encoding::push_display`] and pushes a value.
    fn push_display(&mut self, name: &'static str, value: &[u8], rank: u16) -> Result<(), Error> {
        self.charge(field_cost(name, encoding::display_len(value)))?;
        let mut s = String::new();
        encoding::push_display(&mut s, value);
        self.push_charged(Cow::Borrowed(name), s, rank)
    }

    /// Charges and renders a value kept aside until [`Self::finish`].
    fn defer_display(&mut self, name: &'static str, value: &[u8]) -> Result<String, Error> {
        self.charge(field_cost(name, encoding::display_len(value)))?;
        let mut s = String::new();
        encoding::push_display(&mut s, value);
        Ok(s)
    }

    fn top(&mut self) -> Option<&mut Frame> {
        match self.depth {
            0 => None,
            d => self.stack[d - 1].as_mut(),
        }
    }

    fn push_frame(&mut self, frame: Frame) -> Result<(), Error> {
        if self.depth == SCHEMA_DEPTH {
            return Err(Error::TooDeep);
        }
        self.stack[self.depth] = Some(frame);
        self.depth += 1;
        Ok(())
    }

    fn pop_frame(&mut self) -> Result<Frame, Error> {
        if self.depth == 0 {
            return Err(Error::Syntax);
        }
        self.depth -= 1;
        self.stack[self.depth].take().ok_or(Error::Syntax)
    }

    /// Takes the node the current value must match, refusing a second value.
    fn take_expected(&mut self) -> Result<Node, Error> {
        if let Some(Frame::Array { elem, count, .. }) = self.top() {
            *count = count.checked_add(1).ok_or(Error::ReviewTooLarge)?;
            return Ok(**elem);
        }
        self.expect.take().ok_or(Error::Syntax)
    }

    fn signer_field(&self, value: &[u8]) -> Result<(), Error> {
        if value != self.signer {
            return Err(Error::SignerMismatch);
        }
        Ok(())
    }

    fn end_leaf(&mut self, leaf: Leaf) -> Result<(), Error> {
        use schema::rank;
        let v = core::mem::take(&mut self.value);
        match leaf {
            Leaf::TypeTag => return self.end_type_tag(&v),
            Leaf::ChainId => {
                if v.is_empty() {
                    return Err(Error::InvalidValue);
                }
                self.chain_id_len = v.len();
                self.chain_id = self.defer_display("Chain ID", &v)?;
            }
            Leaf::SignDataType => return self.end_sign_data_type(&v),
            Leaf::AccountNumber => {
                self.account_zero = encoding::parse_u64(&v)? == 0;
            }
            Leaf::Sequence => {
                let sequence = encoding::parse_u64(&v)?;
                if !self.review.off_chain {
                    self.sequence = self.defer_display("Sequence", &v)?;
                } else if sequence != 0 {
                    return Err(Error::InvalidValue);
                }
            }
            Leaf::Memo => {
                if !v.is_empty() {
                    self.memo = self.defer_display("Memo", &v)?;
                }
            }
            Leaf::Gas => {
                if encoding::parse_i64_nonneg(&v)? > rules::MAX_GAS {
                    return Err(Error::InvalidNumber);
                }
                self.gas = self.defer_display(GAS_LABEL, &v)?;
            }
            Leaf::FeeAmount => {
                // tm2 renders a zero fee as an empty list, never as a coin.
                self.fee_amount =
                    encoding::parse_i64_nonneg(&v).map_err(|_| Error::InvalidCoins)?;
                if self.fee_amount == 0 {
                    return Err(Error::InvalidCoins);
                }
            }
            Leaf::FeeDenom => {
                let len = encoding::amount_len(self.fee_amount, &v)?;
                self.charge(field_cost("Fee", len))?;
                let mut fee = String::new();
                encoding::write_amount(&mut fee, self.fee_amount, &v)?;
                self.fee = fee;
            }
            Leaf::Signer => self.signer_field(&v)?,
            Leaf::Address(label, r) => {
                encoding::validate_address(&v)?;
                // gno's MsgSend refuses the zero address as a missing recipient.
                if encoding::is_zero_address(&v) {
                    return Err(Error::InvalidAddress);
                }
                self.push_display(label, &v, r)?;
            }
            Leaf::Coins { label, empty, rank } => self.push_coins(label, &v, empty, rank)?,
            Leaf::DeploySend => {
                // gno refuses coins for a pure package, which could never
                // spend them.
                if self.message.pure_package && !v.is_empty() {
                    return Err(Error::InvalidCoins);
                }
                self.push_coins("Send", &v, Some("None"), rank::SEND)?;
            }
            Leaf::MaxDeposit => {
                // gno reads only the ugnot amount and substitutes the chain
                // default when it is zero, so any other form would display a
                // cap that is not the one enforced.
                if !v.is_empty() && encoding::parse_coin(&v)?.1 != b"ugnot" {
                    return Err(Error::InvalidCoins);
                }
                self.push_coins("Max deposit", &v, Some("Chain default"), rank::MAX_DEPOSIT)?;
            }
            Leaf::MaxSend => {
                self.message.seen_max_send = true;
                // amino omits an empty cap, so a present one holds coins.
                self.push_coins("Max send", &v, None, rank::MAX_SEND)?;
            }
            Leaf::SpendLimit => {
                self.message.seen_spend_limit = true;
                self.push_coins("Spend limit", &v, None, rank::SPEND_LIMIT)?;
            }
            Leaf::SpendPeriod => {
                self.message.seen_spend_period = true;
                // amino omits a zero period, so a present one is positive.
                let secs = encoding::parse_i64_nonneg(&v)?;
                if secs == 0 || secs > rules::MAX_SPEND_PERIOD {
                    return Err(Error::InvalidValue);
                }
                self.push(
                    "Spend period",
                    alloc::format!("{} seconds", secs),
                    rank::SPEND_PERIOD,
                )?;
            }
            Leaf::Origin => {
                signdata::check_origin(&v)?;
                self.push_display("Origin", &v, rank::ORIGIN)?;
            }
            Leaf::Purpose => {
                signdata::check_purpose(&v)?;
                self.push_display("Purpose", &v, rank::PURPOSE)?;
            }
            Leaf::SignDataText => {
                signdata::check_data(&v)?;
                self.push_sign_data_text(&v)?;
            }
            Leaf::Arg => {
                self.message.arg_index += 1;
                let n = self.message.arg_index;
                let name = alloc::format!("Arg {}", n);
                self.charge(field_cost(&name, encoding::display_len(&v)))?;
                let mut s = String::new();
                encoding::push_display(&mut s, &v);
                self.push_charged(Cow::Owned(name), s, rank::ARGS + n)?;
            }
            Leaf::AllowPath => self.end_allow_path(&v)?,
            Leaf::Realm => {
                rules::check_realm_path(&v)?;
                self.push_display("Realm", &v, rank::REALM)?;
            }
            Leaf::Function => {
                rules::check_function_name(&v)?;
                self.push_display("Function", &v, rank::FUNC)?;
            }
            Leaf::PkgTarget => {
                // Only a deployment parks a package for approval.
                rules::check_parked_path(&v)?;
                self.push_display("Package", &v, rank::PKG_PATH)?;
            }
            Leaf::ExpiresAt => {
                let ts = encoding::parse_i64_nonneg(&v)?;
                let s = if ts == 0 {
                    self.push(
                        "Warning",
                        String::from("Session never expires"),
                        rank::WARNING,
                    )?;
                    String::from("Never")
                } else {
                    encoding::format_utc(ts)
                };
                self.push("Expires", s, rank::EXPIRES)?;
            }
            Leaf::PubKey => {
                let mut key = [0u8; 33];
                encoding::decode_base64(&v, &mut key)?;
                if key[0] != 0x02 && key[0] != 0x03 {
                    return Err(Error::InvalidEncoding);
                }
                let addr = encoding::encode_address(&H::hash160(&key));
                // gno refuses a session key whose address is an account's, and
                // the signer's account must exist to pay for the transaction.
                if addr == self.signer {
                    return Err(Error::InvalidValue);
                }
                let mut s = String::new();
                encoding::push_display(&mut s, &addr);
                self.push("Session key", s, rank::SESSION_KEY)?;
            }
            Leaf::PkgHash => {
                if v.len() != 64 || !encoding::is_lower_hex(&v) {
                    return Err(Error::InvalidValue);
                }
                self.push_display("Package hash", &v, rank::PKG_HASH)?;
            }
            Leaf::PkgHeight => {
                let h = encoding::parse_i64_nonneg(&v)?;
                // Zero is no height: gno then approves whatever submission
                // has the hash.
                let submitted = if h == 0 {
                    self.push(
                        "Warning",
                        String::from("Approval is not pinned to a submission"),
                        rank::WARNING,
                    )?;
                    String::from("Any block (not pinned)")
                } else {
                    alloc::format!("block {}", h)
                };
                self.push("Submitted at", submitted, rank::PKG_HEIGHT)?;
            }
            Leaf::PkgName => {
                rules::check_package_name(&v)?;
                self.push_display("Package name", &v, rank::PKG_NAME)?;
            }
            Leaf::PkgPath => self.end_package_path(&v)?,
            Leaf::PkgType => {
                if v != b"MPUserAll" && v != b"MPUserProd" {
                    return Err(Error::InvalidValue);
                }
            }
            Leaf::FileBody => {
                let pkg = self.package.as_mut().ok_or(Error::Syntax)?;
                let body = pkg.body.take().ok_or(Error::Syntax)?;
                pkg.body_hash = body.finalize();
                pkg.pending = Some(pkg.scanner.take().ok_or(Error::Syntax)?.finish());
            }
            Leaf::FileName => self.end_file_name(&v)?,
        }
        self.value = v;
        self.value.clear();
        Ok(())
    }

    /// Shows a tm2 coin set, or what its absence means for the field; `None`
    /// refuses an empty set. Charged before it is rendered.
    fn push_coins(
        &mut self,
        label: &'static str,
        coins: &[u8],
        empty: Option<&'static str>,
        rank: u16,
    ) -> Result<(), Error> {
        let Some(len) = encoding::coins_len(coins)? else {
            let text = empty.ok_or(Error::InvalidCoins)?;
            return self.push(label, String::from(text), rank);
        };
        self.charge(field_cost(label, len))?;
        let rendered = encoding::format_coins(coins)?.ok_or(Error::InvalidCoins)?;
        self.push_charged(Cow::Borrowed(label), rendered, rank)
    }

    /// Shows one entry of a session's allow-paths, with the warning it calls
    /// for. gno accepts 1 to 8 entries of a fixed grammar.
    fn end_allow_path(&mut self, entry: &[u8]) -> Result<(), Error> {
        use rules::AllowPath;
        use schema::rank;
        self.message.allow_paths += 1;
        if self.message.allow_paths > rules::MAX_ALLOW_PATHS {
            return Err(Error::InvalidValue);
        }
        let grant = rules::parse_allow_path(entry)?;
        // gno never lets a session sign auth messages, m_addpkg, m_enable_pkg
        // or m_reject_pkg, so the wildcard is every other message.
        let warning = match grant {
            AllowPath::Wildcard => Some("Session may send coins, call any realm and run scripts"),
            AllowPath::Run => Some("Session may run any script as you"),
            AllowPath::CallsUnder | AllowPath::MessageType => None,
        };
        if let Some(text) = warning {
            self.review.runs_code = true;
            self.push("Warning", String::from(text), rank::WARNING)?;
        }
        let suffix = match grant {
            AllowPath::CallsUnder => SUBPATHS_SUFFIX,
            _ => "",
        };
        const LABEL: &str = "Allowed";
        self.charge(field_cost(
            LABEL,
            encoding::display_len(entry) + suffix.len(),
        ))?;
        let mut s = String::new();
        encoding::push_display(&mut s, entry);
        s.push_str(suffix);
        self.push_charged(Cow::Borrowed(LABEL), s, rank::ALLOW_PATH)
    }

    /// Shows where a package goes. A deployment names its path. A script's
    /// path is set by the chain: gno accepts none or the caller's reserved
    /// one, and replaces both with that path under the chain's own domain.
    fn end_package_path(&mut self, path: &[u8]) -> Result<(), Error> {
        use schema::rank;
        const LABEL: &str = "Package";
        if self.message.kind == Some(MessageKind::Run) {
            const PREFIX: &[u8] = b"gno.land/e/";
            const SUFFIX: &[u8] = b"/run";
            let caller = path
                .strip_prefix(PREFIX)
                .and_then(|rest| rest.strip_suffix(SUFFIX));
            if !path.is_empty() && caller != Some(self.signer.as_slice()) {
                return Err(Error::InvalidValue);
            }
            return self.push(LABEL, String::from("(assigned by chain)"), rank::PKG_PATH);
        }
        self.message.pure_package = !rules::check_deploy_path(path)?;
        // The name precedes the path and is plain ASCII, so the review holds
        // it as written.
        let name = self.review.fields[self.message.start..]
            .iter()
            .find(|f| f.rank == rank::PKG_NAME)
            .ok_or(Error::Syntax)?;
        rules::check_name_matches_path(name.value.as_bytes(), path)?;
        self.push_display(LABEL, path, rank::PKG_PATH)
    }

    /// Counts bytes a package adds to its transaction, and refuses the
    /// payload once no chain's mempool could admit a transaction that large.
    fn count_package_bytes(&mut self, len: usize) -> Result<(), Error> {
        self.package_bytes = self
            .package_bytes
            .checked_add(len as u64)
            .filter(|&total| total <= rules::MAX_TX_LEN)
            .ok_or(Error::ReviewTooLarge)?;
        Ok(())
    }

    /// Refuses a file name that differs from an earlier one by case alone, as
    /// gno does. Names sort bytewise, so the one holding uppercase letters
    /// comes first: those are remembered by digest, and the others compared.
    fn check_case_collision(pkg: &mut PackageState<H>, name: &[u8]) -> Result<(), Error> {
        let has_upper = name.iter().any(u8::is_ascii_uppercase);
        if !has_upper && pkg.folded.is_empty() {
            return Ok(());
        }
        let mut folded = [0u8; rules::MAX_NAME_LEN];
        let folded = &mut folded[..name.len()];
        folded.copy_from_slice(name);
        folded.make_ascii_lowercase();
        let mut hash = H::Sha256::new();
        hash.update(folded);
        let mut digest = [0u8; NAME_DIGEST_LEN];
        digest.copy_from_slice(&hash.finalize()[..NAME_DIGEST_LEN]);
        if pkg.folded.contains(&digest) {
            return Err(Error::InvalidValue);
        }
        if has_upper {
            if pkg.folded.len() == MAX_UPPERCASE_NAMES {
                return Err(Error::ReviewTooLarge);
            }
            pkg.folded.push(digest);
        }
        Ok(())
    }

    /// Closes a package file: checks its name and order, extends the
    /// fingerprint, and keeps what the review shows about it, charged before
    /// it is stored.
    fn end_file_name(&mut self, name: &[u8]) -> Result<(), Error> {
        let signer = self.signer;
        let pkg = self.package.as_mut().ok_or(Error::Syntax)?;
        let prev = &pkg.prev_name[..pkg.prev_name_len];
        if name.is_empty() || (pkg.files > 0 && name <= prev) {
            return Err(Error::UnsortedFiles);
        }
        rules::check_file_name(name)?;
        Self::check_case_collision(pkg, name)?;
        // Each file contributes len(name) || name || SHA256(body); see
        // docs/APDU.md for the full fingerprint definition.
        pkg.fingerprint.update(&(name.len() as u32).to_be_bytes());
        pkg.fingerprint.update(name);
        pkg.fingerprint.update(&pkg.body_hash);
        pkg.prev_name[..name.len()].copy_from_slice(name);
        pkg.prev_name_len = name.len();
        pkg.files = pkg.files.checked_add(1).ok_or(Error::ReviewTooLarge)?;

        // What this file adds to the review is measured and charged first,
        // and only then copied into the package's lists.
        let findings = pkg.pending.take().ok_or(Error::Syntax)?;
        let counts = source::executes(name);
        // gno refuses a script that carries test files.
        if self.message.kind == Some(MessageKind::Run) && rules::is_test_file(name) {
            return Err(Error::InvalidValue);
        }
        if counts && findings.long_import {
            return Err(Error::ValueTooLong);
        }
        pkg.executes |= counts;
        // gno parses a module file of limited size, and refuses a deployment
        // that still has the deprecated one. It reads the deprecated one only
        // in a package without the other, which is known when the package ends.
        let oversized = pkg.body_len > rules::MAX_MODULE_LEN;
        if name == rules::OLD_MODULE_FILE {
            if self.message.kind == Some(MessageKind::AddPackage) {
                return Err(Error::InvalidValue);
            }
            pkg.old_module_oversized = oversized;
        } else if name == rules::MODULE_FILE {
            if oversized {
                return Err(Error::InvalidValue);
            }
            pkg.has_module = true;
        }
        let mut cost = 0;
        let mut slots = 0;
        if counts {
            let mut room = source::MAX_IMPORTS - pkg.found.imports.len();
            for path in &findings.imports {
                if room > 0 && !pkg.found.has_import(path) {
                    room -= 1;
                    slots += 1;
                    cost += field_cost(IMPORT_LABEL, encoding::display_len(path));
                }
            }
            let mut room = source::MAX_ADDRESSES - pkg.found.addresses.len();
            for addr in &findings.addresses {
                if room > 0 && !pkg.found.addresses.contains(addr) {
                    room -= 1;
                    slots += 1;
                    let you = if *addr == signer { YOU_SUFFIX.len() } else { 0 };
                    cost += field_cost(ADDRESS_LABEL, encoding::ADDRESS_LEN + you);
                }
            }
        }
        let body_len = pkg.body_len;
        let listed = pkg.listed.len() < MAX_LISTED_FILES;
        if listed {
            slots += 1;
            let size =
                encoding::decimal_len(body_len) + FILE_SIZE_PREFIX.len() + FILE_SIZE_SUFFIX.len();
            cost += field_cost(FILE_LABEL, encoding::display_len(name) + size);
        }
        self.charge(cost)?;
        // Their fields are counted now too, so a review with too many is
        // refused as this file's name closes.
        self.reserved_fields += slots;
        if self.review.fields.len() + self.reserved_fields > MAX_REVIEW_FIELDS {
            return Err(Error::ReviewTooLarge);
        }

        let pkg = self.package.as_mut().ok_or(Error::Syntax)?;
        if counts {
            for path in &findings.imports {
                pkg.found.add_import(path);
            }
            for addr in &findings.addresses {
                pkg.found.add_address(addr);
            }
            pkg.found.more_imports |= findings.more_imports;
            pkg.found.more_addresses |= findings.more_addresses;
        }
        if listed {
            let mut s = String::new();
            encoding::push_display(&mut s, name);
            let _ = write!(s, "{}{}{}", FILE_SIZE_PREFIX, body_len, FILE_SIZE_SUFFIX);
            pkg.listed.push(s);
        }
        Ok(())
    }

    /// Shows the text of a sign-data document with its line feeds as `\n`.
    /// They are the only control characters it may hold, and a backslash is
    /// shown doubled, so no other text displays the same.
    fn push_sign_data_text(&mut self, text: &[u8]) -> Result<(), Error> {
        const LABEL: &str = "Message";
        const LINE_FEED: &str = "\\n";
        let lines = text.split(|&c| c == b'\n');
        let len: usize = lines
            .clone()
            .map(|line| encoding::display_len(line) + LINE_FEED.len())
            .sum::<usize>()
            - LINE_FEED.len();
        self.charge(field_cost(LABEL, len))?;
        let mut s = String::new();
        for (i, line) in lines.enumerate() {
            if i > 0 {
                s.push_str(LINE_FEED);
            }
            encoding::push_display(&mut s, line);
        }
        self.push_charged(Cow::Borrowed(LABEL), s, schema::rank::SIGN_DATA_TEXT)
    }

    /// Opens the message of a sign-data document. Everything else in such a
    /// document is fixed: zero account number, sequence and gas, no fee, no
    /// memo and no other message.
    fn end_sign_data_type(&mut self, tag: &[u8]) -> Result<(), Error> {
        if tag != signdata::MSG_TYPE.as_bytes() {
            return Err(Error::UnknownMessage);
        }
        let fixed = self.messages == 0
            && self.account_zero
            && self.fee.is_empty()
            && self.gas == "0"
            && self.memo.is_empty();
        if !fixed {
            return Err(Error::InvalidValue);
        }
        // The gas is fixed and not shown, so it costs the review nothing.
        self.review_bytes -= field_cost(GAS_LABEL, self.gas.len());
        self.gas = String::new();
        let Some(Frame::Object {
            entries,
            next,
            typed,
            ..
        }) = self.top()
        else {
            return Err(Error::Syntax);
        };
        typed.take().ok_or(Error::Syntax)?;
        *entries = schema::SIGN_DATA_MESSAGE;
        *next = 0;
        self.messages = 1;
        self.review.off_chain = true;
        self.message = MessageState {
            kind: Some(MessageKind::SignData),
            start: self.review.fields.len(),
            ..Default::default()
        };
        self.push("Type", String::from("Off-chain proof"), schema::rank::TYPE)?;
        self.value.clear();
        Ok(())
    }

    fn end_type_tag(&mut self, tag: &[u8]) -> Result<(), Error> {
        let Some(Frame::Object {
            entries,
            next,
            typed,
            scope,
        }) = self.top()
        else {
            return Err(Error::Syntax);
        };
        let kind = typed.take().ok_or(Error::Syntax)?;
        let (selected, info) = schema::lookup(kind, tag).ok_or(match kind {
            Typed::Message => Error::UnknownMessage,
            _ => Error::InvalidValue,
        })?;
        *entries = selected;
        *next = 0;
        let is_message = *scope == Scope::Message;

        if is_message {
            // A sign-data document holds its one message and nothing else.
            if self.review.off_chain {
                return Err(Error::InvalidValue);
            }
            // No chain has a longer ID, so no transaction can name one.
            if self.chain_id_len > rules::MAX_CHAIN_ID_LEN {
                return Err(Error::InvalidValue);
            }
            // tm2 writes a zero fee without its denomination, and the fee a
            // node then decodes fails Tx.ValidateBasic.
            if self.fee.is_empty() {
                return Err(Error::InvalidCoins);
            }
            // The ante handler charges gas for every byte of a transaction.
            if self.gas == "0" {
                return Err(Error::InvalidNumber);
            }
            let info = info.ok_or(Error::Syntax)?;
            self.messages += 1;
            if self.messages > MAX_MESSAGES {
                return Err(Error::TooManyMessages);
            }
            self.message = MessageState {
                kind: Some(info.kind),
                start: self.review.fields.len(),
                ..Default::default()
            };
            self.review.blind |= info.blind;
            self.review.runs_code |= info.blind;
            self.push("Type", String::from(info.title), schema::rank::TYPE)?;
            let warning = match info.kind {
                MessageKind::Run => {
                    Some("Script acts as your account. Max send limits transfers from your account")
                }
                // A chain that parks submissions for approval may take a
                // charge it sets itself, which no field of the message caps.
                MessageKind::AddPackage => Some("Chain may charge a submission fee not shown here"),
                _ => None,
            };
            if let Some(text) = warning {
                self.push("Warning", String::from(text), schema::rank::WARNING)?;
            }
        }
        self.value.clear();
        Ok(())
    }

    fn end_message(&mut self) -> Result<(), Error> {
        use schema::rank;
        // Absent omitempty fields still change what the message means.
        if self.message.kind == Some(MessageKind::Run) && !self.message.seen_max_send {
            self.push(
                "Max send",
                String::from("None (cannot send your coins)"),
                rank::MAX_SEND,
            )?;
        }
        if self.message.kind == Some(MessageKind::CreateSession) {
            if !self.message.seen_spend_limit {
                self.push(
                    "Spend limit",
                    String::from("None (cannot spend your coins)"),
                    rank::SPEND_LIMIT,
                )?;
            } else if !self.message.seen_spend_period {
                self.push(
                    "Warning",
                    String::from("Spend limit never resets"),
                    rank::WARNING,
                )?;
                self.push(
                    "Spend period",
                    String::from("Lifetime (never resets)"),
                    rank::SPEND_PERIOD,
                )?;
            }
        }
        // Stable, so repeated labels keep their payload order.
        self.review.fields[self.message.start..].sort_by_key(|f| f.rank);
        Ok(())
    }

    /// Shows what the executed source imports and which addresses it spells
    /// out. Lists past their limit are announced, never silently cut.
    fn push_findings(&mut self, found: &Findings) -> Result<(), Error> {
        use schema::rank;
        if found.more_imports {
            self.push(
                "Warning",
                alloc::format!("Over {} imports, not all shown", source::MAX_IMPORTS),
                rank::WARNING,
            )?;
        }
        if found.more_addresses {
            self.push(
                "Warning",
                alloc::format!(
                    "Over {} addresses in code, not all shown",
                    source::MAX_ADDRESSES
                ),
                rank::WARNING,
            )?;
        }
        if found.imports.is_empty() {
            self.push("Imports", String::from("None"), rank::PKG_IMPORTS)?;
        }
        // Listed imports, addresses and files were charged as they were found.
        for path in &found.imports {
            let mut s = String::new();
            encoding::push_display(&mut s, path);
            self.push_charged(Cow::Borrowed(IMPORT_LABEL), s, rank::PKG_IMPORTS)?;
        }
        if found.addresses.is_empty() {
            self.push(
                "Addresses in code",
                String::from("None found"),
                rank::PKG_ADDRESSES,
            )?;
        }
        for addr in &found.addresses {
            let mut s = String::new();
            encoding::push_display(&mut s, addr);
            if *addr == self.signer {
                s.push_str(YOU_SUFFIX);
            }
            self.push_charged(Cow::Borrowed(ADDRESS_LABEL), s, rank::PKG_ADDRESSES)?;
        }
        Ok(())
    }

    fn end_package(&mut self) -> Result<(), Error> {
        use schema::rank;
        let pkg = self.package.take().ok_or(Error::Syntax)?;
        // gno refuses a package with no file to execute, and a deployment
        // without its module file.
        // What was reserved for the lists is pushed below.
        self.reserved_fields = 0;
        let deployment = self.message.kind == Some(MessageKind::AddPackage);
        if !pkg.executes || (deployment && !pkg.has_module) {
            return Err(Error::InvalidValue);
        }
        if pkg.old_module_oversized && !pkg.has_module {
            return Err(Error::InvalidValue);
        }
        self.push_findings(&pkg.found)?;
        let mut fp = String::new();
        encoding::push_hex(&mut fp, &pkg.fingerprint.finalize());
        self.push("Files", alloc::format!("{}", pkg.files), rank::PKG_FILES)?;
        let unlisted = pkg.files as usize - pkg.listed.len();
        for name in pkg.listed {
            self.push_charged(Cow::Borrowed(FILE_LABEL), name, rank::PKG_FILE_LIST)?;
        }
        if unlisted > 0 {
            self.push(
                FILE_LABEL,
                alloc::format!("and {} more", unlisted),
                rank::PKG_FILE_LIST,
            )?;
        }
        self.push(
            "Source size",
            alloc::format!("{} bytes", pkg.bytes),
            rank::PKG_SIZE,
        )?;
        self.push("Fingerprint", fp, rank::PKG_FINGERPRINT)?;
        Ok(())
    }
}

impl<H: Hashes> Sink for Parser<H> {
    fn begin_object(&mut self) -> Result<(), Error> {
        let (entries, typed) = match self.take_expected()? {
            Node::Obj(entries) => (entries, None),
            Node::Typed(kind) => (schema::tag_entries(kind), Some(kind)),
            _ => return Err(Error::UnexpectedType),
        };
        // A tm2 fee is a single coin: a second one is refused as it opens.
        if core::ptr::eq(entries, schema::FEE_COIN) {
            if let Some(Frame::Array { count, .. }) = self.top() {
                if *count > 1 {
                    return Err(Error::InvalidCoins);
                }
            }
        }
        let scope = match (entries, typed) {
            (_, Some(Typed::Message)) => Scope::Message,
            (e, _) if core::ptr::eq(e, schema::PACKAGE) => Scope::Package,
            _ => Scope::Plain,
        };
        if scope == Scope::Package {
            if self.package.is_some() {
                return Err(Error::Syntax);
            }
            self.package = Some(PackageState {
                fingerprint: H::Sha256::new(),
                body: None,
                body_hash: [0; 32],
                body_len: 0,
                scanner: None,
                pending: None,
                found: Findings::default(),
                listed: Vec::new(),
                folded: Vec::new(),
                prev_name: [0; MAX_FILE_NAME_LEN],
                prev_name_len: 0,
                files: 0,
                bytes: 0,
                executes: false,
                has_module: false,
                old_module_oversized: false,
            });
        }
        self.push_frame(Frame::Object {
            entries,
            next: 0,
            typed,
            scope,
        })
    }

    fn end_object(&mut self) -> Result<(), Error> {
        let Frame::Object {
            entries,
            next,
            typed,
            scope,
        } = self.pop_frame()?
        else {
            return Err(Error::Syntax);
        };
        if typed.is_some() || entries[next..].iter().any(|e| e.required) {
            return Err(Error::MissingKey);
        }
        match scope {
            Scope::Message => self.end_message(),
            Scope::Package => self.end_package(),
            Scope::Plain => Ok(()),
        }
    }

    fn begin_array(&mut self) -> Result<(), Error> {
        let Node::Arr(elem, min) = self.take_expected()? else {
            return Err(Error::UnexpectedType);
        };
        self.push_frame(Frame::Array {
            elem,
            count: 0,
            min: min as usize,
        })
    }

    fn end_array(&mut self) -> Result<(), Error> {
        let Frame::Array { count, min, .. } = self.pop_frame()? else {
            return Err(Error::Syntax);
        };
        if count < min {
            return Err(Error::MissingKey);
        }
        Ok(())
    }

    fn key(&mut self, key: &[u8]) -> Result<(), Error> {
        let Some(Frame::Object { entries, next, .. }) = self.top() else {
            return Err(Error::Syntax);
        };
        // Keys must come in schema order, which is amino's sorted order; any
        // entry skipped on the way must be optional.
        let found = entries[*next..]
            .iter()
            .position(|e| e.key.as_bytes() == key)
            .ok_or(Error::UnknownKey)?;
        if entries[*next..*next + found].iter().any(|e| e.required) {
            return Err(Error::MissingKey);
        }
        let node = entries[*next + found].node;
        *next += found + 1;
        self.expect = Some(node);
        Ok(())
    }

    fn begin_string(&mut self) -> Result<(), Error> {
        let Node::Str(leaf) = self.take_expected()? else {
            return Err(Error::UnexpectedType);
        };
        self.leaf = Some(leaf);
        self.value.clear();
        if leaf == Leaf::FileBody {
            let pkg = self.package.as_mut().ok_or(Error::Syntax)?;
            pkg.body = Some(H::Sha256::new());
            pkg.body_len = 0;
            pkg.scanner = Some(Scanner::new());
        }
        Ok(())
    }

    fn string_bytes(&mut self, bytes: &[u8]) -> Result<(), Error> {
        match self.leaf {
            Some(Leaf::FileBody) => {
                self.count_package_bytes(bytes.len())?;
                let pkg = self.package.as_mut().ok_or(Error::Syntax)?;
                let len = bytes.len() as u64;
                pkg.bytes = pkg.bytes.checked_add(len).ok_or(Error::ReviewTooLarge)?;
                pkg.body_len = pkg.body_len.checked_add(len).ok_or(Error::ReviewTooLarge)?;
                pkg.body.as_mut().ok_or(Error::Syntax)?.update(bytes);
                pkg.scanner.as_mut().ok_or(Error::Syntax)?.feed(bytes);
                Ok(())
            }
            Some(leaf) => {
                let limit = match leaf {
                    Leaf::FileName => MAX_FILE_NAME_LEN,
                    _ => MAX_VALUE_LEN,
                };
                let room = limit - self.value.len();
                if leaf == Leaf::FileName {
                    // Whichever limit a byte passes first is reported, however
                    // the bytes are split into chunks.
                    let counted = bytes.len().min(room);
                    self.count_package_bytes(counted)?;
                }
                if bytes.len() > room {
                    return Err(Error::ValueTooLong);
                }
                self.value.extend_from_slice(bytes);
                Ok(())
            }
            None => Err(Error::Syntax),
        }
    }

    fn end_string(&mut self) -> Result<(), Error> {
        let leaf = self.leaf.take().ok_or(Error::Syntax)?;
        self.end_leaf(leaf)
    }
}
