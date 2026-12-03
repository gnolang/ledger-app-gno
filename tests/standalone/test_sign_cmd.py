import base64
import json

import pytest
from application_client.gno_command_sender import (
    CLA,
    MAX_APDU_LEN,
    P1,
    P2,
    Errors,
    GnoCommandSender,
    InsType,
    split_message,
)
from application_client.gno_response_unpacker import unpack_sign_tx_response
from application_client.navigation import toggle_package_transactions
from application_client.utils import (
    check_signature_validity,
    load_vectors,
    reference_signature,
    sign_bytes,
)
from ecdsa.keys import BadSignatureError
from ragger.error import ExceptionRAPDU

VECTORS = load_vectors()
PATH = "m/" + VECTORS["path"]
PUBKEY = bytes.fromhex(VECTORS["pubkey"])


@pytest.fixture
def packages_enabled(device, backend, navigator):
    """Turns the Packages setting on for one test and off again afterwards,
    since the setting is stored on the device. It toggles the switch, so the
    setting must be off and the home screen showing when the test starts."""
    toggle_package_transactions(device, backend, navigator)
    try:
        yield
    finally:
        toggle_package_transactions(device, backend, navigator)


CLEAR_SIGNED = [
    "send",
    "send_memo",
    "memo_escapes",
    "call",
    "call_send_no_args",
    "two_msgs",
    "enable_pkg",
    "reject_pkg",
    "create_session",
    "revoke_session",
    "revoke_all_sessions",
]
PACKAGE_TXS = ["addpkg", "run", "run_max_send", "addpkg_highlights"]


def assert_signed(name: str, signature: bytes) -> None:
    payload = sign_bytes(VECTORS, name)
    assert check_signature_validity(PUBKEY, signature, payload)
    # RFC 6979 makes the signature deterministic, so it must equal gno's own.
    assert signature == reference_signature(VECTORS, name)


@pytest.mark.parametrize("name", CLEAR_SIGNED)
def test_sign_clear(backend, scenario_navigator, name):
    client = GnoCommandSender(backend)
    with client.sign_tx(PATH, sign_bytes(VECTORS, name)):
        scenario_navigator.review_approve(test_name=f"test_sign_clear_{name}")
    assert_signed(name, unpack_sign_tx_response(client.get_async_response().data))


def test_sign_rejected(backend, scenario_navigator):
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        with client.sign_tx(PATH, sign_bytes(VECTORS, "send")):
            scenario_navigator.review_reject()
    assert e.value.status == Errors.SW_DENY
    assert len(e.value.data) == 0
    backend.wait_for_home_screen()
    assert_session_closed(backend, b"")


@pytest.mark.parametrize("name", PACKAGE_TXS)
def test_sign_package_disabled_by_default(backend, name):
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui(PATH, sign_bytes(VECTORS, name))
    assert e.value.status == Errors.SW_PACKAGE_TX_DISABLED


@pytest.mark.parametrize("name", PACKAGE_TXS)
def test_sign_package_with_setting(backend, packages_enabled, scenario_navigator, name):
    client = GnoCommandSender(backend)
    with client.sign_tx(PATH, sign_bytes(VECTORS, name)):
        scenario_navigator.review_approve_with_warning(test_name=f"test_sign_package_{name}")
    assert_signed(name, unpack_sign_tx_response(client.get_async_response().data))


def test_sign_package_at_review_limits(backend, packages_enabled, scenario_navigator):
    """A package with more imports, addresses and files than the review lists,
    plus a long memo, still fits in device memory and signs. The reference
    screens hold every page of it, overflow notices included."""
    name = "addpkg_limits"
    client = GnoCommandSender(backend)
    with client.sign_tx(PATH, sign_bytes(VECTORS, name)):
        scenario_navigator.review_approve_with_warning(test_name="test_sign_package_at_review_limits")
    assert_signed(name, unpack_sign_tx_response(client.get_async_response().data))


# With five import paths padded, this memo brings the review of the limits
# vector to 3060 of its 3072 bytes, in all of its 58 fields.
NEAR_LIMIT_MEMO_LEN = 455


def near_limit_payload(import_padding: int) -> bytes:
    """The limits vector with the longest memo and longer import paths."""
    long_dir = b"very/long/import/path/for/limits"
    return (
        sign_bytes(VECTORS, "addpkg_limits")
        .replace(long_dir, long_dir + b"/x" * import_padding)
        .replace(b'"memo":"' + b"m" * 256, b'"memo":"' + b"m" * NEAR_LIMIT_MEMO_LEN)
    )


def test_sign_review_near_memory_limit(backend, packages_enabled, scenario_navigator):
    """Within a few bytes of MAX_REVIEW_BYTES, with MAX_REVIEW_FIELDS fields.
    Nano X has the least heap to show it."""
    payload = near_limit_payload(5)
    client = GnoCommandSender(backend)
    with client.sign_tx(PATH, payload):
        scenario_navigator.review_approve_with_warning(test_name="test_sign_review_near_memory_limit")
    signature = unpack_sign_tx_response(client.get_async_response().data)
    assert check_signature_validity(PUBKEY, signature, payload)


def test_sign_review_over_limit_is_refused(backend):
    """Past MAX_REVIEW_BYTES the device refuses rather than truncating."""
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui(PATH, near_limit_payload(30))
    assert e.value.status == Errors.SW_TX_TOO_LARGE


@pytest.mark.parametrize("name", ["addpkg", "create_session_run"])
def test_sign_setting_is_read_when_the_payload_ends(device, backend, navigator, name):
    """The Packages setting that counts is the one in force when the last
    chunk arrives: turned off after the whole payload was sent, it refuses
    the signature, and the session is closed."""
    client = GnoCommandSender(backend)
    toggle_package_transactions(device, backend, navigator)
    try:
        client.sign_tx_start(PATH)
        for chunk in split_message(sign_bytes(VECTORS, name), MAX_APDU_LEN):
            backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_MORE, data=chunk)
    finally:
        toggle_package_transactions(device, backend, navigator)
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_LAST, data=b"")
    assert e.value.status == Errors.SW_PACKAGE_TX_DISABLED
    backend.wait_for_home_screen()
    assert_session_closed(backend, b"")


@pytest.mark.parametrize("name", ["addpkg", "create_session_run"])
def test_sign_setting_turned_on_before_the_payload_ends(device, backend, navigator, scenario_navigator, name):
    """Nor does the setting have to be on when the payload starts: turned on
    after every byte was sent, the last chunk leads to the review and to
    gno's signature."""
    client = GnoCommandSender(backend)
    client.sign_tx_start(PATH)
    for chunk in split_message(sign_bytes(VECTORS, name), MAX_APDU_LEN):
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_MORE, data=chunk)
    toggle_package_transactions(device, backend, navigator)
    try:
        with backend.exchange_async(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_LAST, data=b""):
            if name in PACKAGE_TXS:
                scenario_navigator.review_approve_with_warning(do_comparison=False)
            else:
                scenario_navigator.review_approve(do_comparison=False)
        assert_signed(name, unpack_sign_tx_response(backend.last_async_response.data))
    finally:
        toggle_package_transactions(device, backend, navigator)


def test_sign_package_rejected_at_warning(backend, packages_enabled, scenario_navigator):
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        with client.sign_tx(PATH, sign_bytes(VECTORS, "addpkg")):
            scenario_navigator.review_reject_with_warning()
    assert e.value.status == Errors.SW_DENY
    assert len(e.value.data) == 0
    backend.wait_for_home_screen()
    assert_session_closed(backend, b"")


def test_sign_wrong_signer_in_a_later_message(backend):
    """Every message is signed by the device's account: a second message
    from another address is refused, and the session closed."""
    doc = sign_bytes(VECTORS, "two_msgs")
    other = VECTORS["accounts"][0]["address"].encode()
    own = b'"from_address":"' + VECTORS["address"].encode() + b'"'
    assert doc.count(own) == 2
    first = doc.index(own) + len(own)
    payload = doc[:first] + doc[first:].replace(own, b'"from_address":"' + other + b'"')
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui(PATH, payload)
    assert e.value.status == Errors.SW_TX_WRONG_SIGNER
    assert_session_closed(backend, b"")


def test_sign_impossible_text_is_refused_where_it_arrives(backend):
    """A chunk that ends inside a memo on bytes no valid text starts with is
    refused itself, not acknowledged until the memo closes."""
    doc = sign_bytes(VECTORS, "send_memo")
    memo = doc.index(b'"memo":"') + len(b'"memo":"')
    for impossible in (b"\xe0\x80", b"\\uf"):
        client = GnoCommandSender(backend)
        client.sign_tx_start(PATH)
        with pytest.raises(ExceptionRAPDU) as e:
            backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_MORE, data=doc[:memo] + impossible)
        assert e.value.status == Errors.SW_TX_PARSING_FAIL
        assert_session_closed(backend, b"")


def test_sign_wrong_signer(backend):
    """Account 1 must not sign a message whose signer is account 0."""
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui("m/44'/118'/1'/0/0", sign_bytes(VECTORS, "send"))
    assert e.value.status == Errors.SW_TX_WRONG_SIGNER


@pytest.mark.parametrize(
    "mutation",
    [
        (b'"chain_id":', b' "chain_id":'),  # whitespace
        (b"/bank.MsgSend", b"/bank.MsgMultiSend"),  # unregistered message
        (b'"memo":"",', b'"memo":"","extra":"",'),  # unknown key
        (b'"sequence":"3"', b'"sequence":"03"'),  # non-canonical number
    ],
)
def test_sign_malformed(backend, mutation):
    client = GnoCommandSender(backend)
    payload = sign_bytes(VECTORS, "send").replace(*mutation, 1)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui(PATH, payload)
    assert e.value.status == Errors.SW_TX_PARSING_FAIL


def test_sign_truncated(backend):
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui(PATH, sign_bytes(VECTORS, "send")[:-1])
    assert e.value.status == Errors.SW_TX_PARSING_FAIL


def test_sign_value_too_long(backend):
    client = GnoCommandSender(backend)
    payload = sign_bytes(VECTORS, "send_memo").replace(b'"memo":"thanks"', b'"memo":"' + b"m" * 513 + b'"', 1)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui(PATH, payload)
    assert e.value.status == Errors.SW_TX_TOO_LARGE


def test_sign_without_session(backend):
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_LAST, data=b"{}")
    assert e.value.status == Errors.SW_TX_NO_SESSION


def test_sign_without_session_precedence(backend):
    """Without a session, a well-formed continuation that reaches the app
    gets TX_NO_SESSION even when it is too long for a chunk, and one with a
    wrong P2 gets WRONG_P1P2 first."""
    oversized = bytes(256)
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange_raw(extended_apdu(InsType.SIGN_TX, P1.SIGN_TX_NEXT, P2.SIGN_TX_MORE, oversized))
    assert e.value.status == Errors.SW_TX_NO_SESSION
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=0x01, data=b"{}")
    assert e.value.status == Errors.SW_WRONG_P1P2


def test_sign_error_closes_session(backend):
    """After a rejected chunk, continuing the same payload must fail."""
    client = GnoCommandSender(backend)
    client.sign_tx_start(PATH)
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_MORE, data=b"[")
    assert e.value.status == Errors.SW_TX_PARSING_FAIL
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_LAST, data=b"{}")
    assert e.value.status == Errors.SW_TX_NO_SESSION


def test_sign_path_chunk_must_announce_more(backend):
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_FIRST, p2=P2.SIGN_TX_LAST)
    assert e.value.status == Errors.SW_WRONG_P1P2


def test_sign_large_package_streams(backend, packages_enabled, scenario_navigator):
    """A payload far larger than RAM is hashed and parsed as it streams."""
    name = "run"
    payload = sign_bytes(VECTORS, name).replace(b'"body":"package main', b'"body":"// ' + b"x" * 60_000 + b"\\npackage main", 1)
    client = GnoCommandSender(backend)
    with client.sign_tx(PATH, payload):
        scenario_navigator.review_approve_with_warning(do_comparison=False)
    signature = unpack_sign_tx_response(client.get_async_response().data)
    assert check_signature_validity(PUBKEY, signature, payload)


# Sessions allowed vm/run, or "*" which includes it.
CODE_RUNNING_SESSIONS = ["create_session_run", "create_session_minimal"]


@pytest.mark.parametrize("name", CODE_RUNNING_SESSIONS)
def test_sign_session_running_code_disabled_by_default(backend, name):
    """A session that may run scripts as the account needs the Packages
    setting, like m_run itself."""
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui(PATH, sign_bytes(VECTORS, name))
    assert e.value.status == Errors.SW_PACKAGE_TX_DISABLED


@pytest.mark.parametrize("name", CODE_RUNNING_SESSIONS)
def test_sign_session_running_code_with_setting(backend, packages_enabled, scenario_navigator, name):
    client = GnoCommandSender(backend)
    with client.sign_tx(PATH, sign_bytes(VECTORS, name)):
        scenario_navigator.review_approve(test_name=f"test_sign_clear_{name}")
    assert_signed(name, unpack_sign_tx_response(client.get_async_response().data))


@pytest.mark.parametrize("max_deposit", [b"1foo", b"0ugnot", b"1ugnot,1zzz"])
def test_sign_max_deposit_must_be_ugnot(backend, max_deposit):
    """gno only reads ugnot from max_deposit; any other form would show a cap
    that the chain does not enforce."""
    client = GnoCommandSender(backend)
    payload = sign_bytes(VECTORS, "call").replace(b'"max_deposit":""', b'"max_deposit":"' + max_deposit + b'"', 1)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui(PATH, payload)
    assert e.value.status == Errors.SW_TX_PARSING_FAIL


def test_sign_long_file_names_are_refused(backend):
    """Sixteen listed file names near gno's 256-byte limit exceed the review
    budget, and are refused instead of exhausting the heap."""
    doc = sign_bytes(VECTORS, "addpkg")
    start = doc.index(b'"files":[') + len(b'"files":[')
    end = doc.index(b'],"name":"hello"')
    files = [b'{"body":"package hello\\n","name":"' + b"a" * 240 + f"f{i:02}.gno".encode() + b'"}' for i in range(16)]
    payload = doc[:start] + b",".join(files) + doc[end:]
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui(PATH, payload)
    assert e.value.status == Errors.SW_TX_TOO_LARGE


def repeated(name: str, messages: int) -> bytes:
    """The vector `name` with its one message repeated."""
    doc = sign_bytes(VECTORS, name)
    start = doc.index(b'"msgs":[') + len(b'"msgs":[')
    end = doc.index(b'],"sequence"')
    return doc[:start] + b",".join([doc[start:end]] * messages) + doc[end:]


def call_with_args(args: int) -> bytes:
    """The call vector with `args` one-character arguments."""
    old_args = b'"args":["1","Hello","World"]'
    doc = sign_bytes(VECTORS, "call")
    assert doc.count(old_args) == 1
    return doc.replace(old_args, b'"args":[' + b",".join([b'"a"'] * args) + b"]")


# Limits of src/tx/mod.rs, and what a transaction, a send and a call without
# arguments each add to a review.
MAX_MESSAGES = 8
MAX_REVIEW_FIELDS = 58
TRANSACTION_FIELDS = 5
SEND_FIELDS = 3
CALL_FIELDS = 5
MOST_ARGS = MAX_REVIEW_FIELDS - TRANSACTION_FIELDS - CALL_FIELDS
# Nine sends are one message too many and far from any other limit.
assert TRANSACTION_FIELDS + (MAX_MESSAGES + 1) * SEND_FIELDS < MAX_REVIEW_FIELDS


@pytest.mark.parametrize("payload", [repeated("send", MAX_MESSAGES + 1), call_with_args(MOST_ARGS + 1)])
def test_sign_over_message_or_field_limit(backend, payload):
    """One message or one field too many is refused, far below the byte budget."""
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui(PATH, payload)
    assert e.value.status == Errors.SW_TX_TOO_LARGE


def test_sign_at_message_and_field_limits(backend, scenario_navigator):
    """Exactly the most messages, and exactly the most fields, are reviewed."""
    client = GnoCommandSender(backend)
    for payload in (repeated("send", MAX_MESSAGES), call_with_args(MOST_ARGS)):
        with client.sign_tx(PATH, payload):
            scenario_navigator.review_approve(do_comparison=False)
        signature = unpack_sign_tx_response(client.get_async_response().data)
        assert check_signature_validity(PUBKEY, signature, payload)
        backend.wait_for_home_screen()


FEE = b'"fee":{"amount":[{"amount":"1000","denom":"ugnot"}],"gas":"100000"}'
HELLO = b'"name":"hello","path":"gno.land/r/demo/hello"'
# One byte over the 256 gno allows a package path.
LONG_PATH = b"gno.land/r/" + b"a" * 246
SESSION_KEY = json.loads(sign_bytes(VECTORS, "create_session"))["msgs"][0]["session_key"]["value"].encode()
OWN_KEY = base64.b64encode(PUBKEY)


@pytest.mark.parametrize(
    "name, old, new",
    [
        # gno's Tx.ValidateBasic: gas above 2^60 - 1, and no fee.
        ("send", b'"gas":"100000"', b'"gas":"1152921504606846976"'),
        ("send", FEE, b'"fee":{"amount":[],"gas":"100000"}'),
        # The ante handler charges gas for the transaction's own bytes.
        ("send", b'"gas":"100000"', b'"gas":"0"'),
        # No chain has an ID over 50 bytes.
        ("send", b'"chain_id":"test-chain"', b'"chain_id":"' + b"c" * 51 + b'"'),
        # A denomination over 274 bytes, as a fee and as an amount.
        ("send", b'"denom":"ugnot"', b'"denom":"' + b"a" * 275 + b'"'),
        ("send", b'"amount":"1234567ugnot"', b'"amount":"1' + b"a" * 275 + b'"'),
        # m_call: a realm that is not one, a function that is not an identifier.
        ("call", b'"pkg_path":"gno.land/r/demo/boards"', b'"pkg_path":"gno.land/p/demo/boards"'),
        ("call", b'"pkg_path":"gno.land/r/demo/boards"', b'"pkg_path":""'),
        ("call", b'"func":"CreateThread"', b'"func":"Create Thread"'),
        ("call", b'"func":"CreateThread"', b'"func":""'),
        ("call", b'"func":"CreateThread"', b'"func":"createThread"'),
        # A path longer than any package's.
        ("call", b'"pkg_path":"gno.land/r/demo/boards"', b'"pkg_path":"' + LONG_PATH + b'"'),
        ("enable_pkg", b'"pkg_path":"gno.land/r/demo/hello"', b'"pkg_path":"' + LONG_PATH + b'"'),
        ("reject_pkg", b'"pkg_path":"gno.land/r/demo/hello"', b'"pkg_path":"' + LONG_PATH + b'"'),
        # Approving or rejecting nothing.
        ("enable_pkg", b'"pkg_path":"gno.land/r/demo/hello"', b'"pkg_path":""'),
        ("reject_pkg", b'"pkg_path":"gno.land/r/demo/hello"', b'"pkg_path":""'),
        # Or a package at a path no deployment can have.
        ("enable_pkg", b'"pkg_path":"gno.land/r/demo/hello"', b'"pkg_path":"hello"'),
        ("reject_pkg", b'"pkg_path":"gno.land/r/demo/hello"', b'"pkg_path":"/"'),
        # A domain no chain can have.
        ("call", b'"pkg_path":"gno.land/r/demo/boards"', b'"pkg_path":"-gno.land/r/demo/boards"'),
        # A session without allow-paths, with an unknown one, or a period over 30 days.
        ("create_session", b'"allow_paths":["vm/exec:gno.land/r/demo/boards"],', b""),
        ("create_session", b'"vm/exec:gno.land/r/demo/boards"', b'"vm/add_package"'),
        ("create_session", b'"spend_period":"86400"', b'"spend_period":"2592001"'),
        # A session key that is the account's own.
        ("create_session", SESSION_KEY, OWN_KEY),
        ("revoke_session", SESSION_KEY, OWN_KEY),
        # A deployment with no path, outside realms and pure packages, under
        # another name than its path's, or with coins for a pure package.
        ("addpkg", b'"path":"gno.land/r/demo/hello"', b'"path":""'),
        ("addpkg", b'"path":"gno.land/r/demo/hello"', b'"path":"hello"'),
        ("addpkg", HELLO, b'"name":"hello_test","path":"gno.land/r/demo/hello_test"'),
        ("addpkg", HELLO, b'"name":"filetests","path":"gno.land/r/demo/filetests"'),
        ("addpkg", b'"path":"gno.land/r/demo/hello"', b'"path":"gno.land/r/demo/hi"'),
        ("addpkg_highlights", b'"path":"gno.land/r/demo/tipjar"', b'"path":"gno.land/p/demo/tipjar"'),
        # A file name gno refuses, names differing by case, a file type gno
        # does not store, a package with nothing to execute.
        ("addpkg", b'"files":[', b'"files":[{"body":"","name":"Hello.gno"},'),
        ("addpkg", b'"files":[', b'"files":[{"body":"package hello\\n","name":"HELLO.gno"},'),
        ("addpkg", b'"name":"hello.gno"}', b'"name":"hello.gno"},{"body":"","name":"notes.txt"}'),
        ("addpkg", b'"name":"hello.gno"', b'"name":"hello.md"'),
        ("addpkg", b'"name":"hello.gno"', b'"name":"hello_test.gno"'),
        # A deployment without its module file, or with the deprecated one.
        ("addpkg", b'"name":"gnomod.toml"', b'"name":"gnomod.md"'),
        ("addpkg", b'"files":[', b'"files":[{"body":"","name":"gno.mod"},'),
        # A script that carries a test beside its code.
        ("run", b'"name":"main.gno"}', b'"name":"main.gno"},{"body":"package main\\n","name":"main_test.gno"}'),
    ],
)
def test_sign_refuses_what_gno_refuses(backend, name, old, new):
    """Messages gno's stateless checks refuse are refused before any review."""
    doc = sign_bytes(VECTORS, name)
    assert doc.count(old) == 1
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui(PATH, doc.replace(old, new))
    assert e.value.status == Errors.SW_TX_PARSING_FAIL


def message_of(name: str) -> bytes:
    """The one message of a vector."""
    doc = sign_bytes(VECTORS, name)
    return doc[doc.index(b'"msgs":[') + len(b'"msgs":[') : doc.index(b'],"sequence"')]


def followed_by_a_send(name: str) -> bytes:
    """The vector `name` with a send after its message."""
    doc = sign_bytes(VECTORS, name)
    end = doc.index(b'],"sequence"')
    return doc[:end] + b"," + message_of("send") + doc[end:]


@pytest.mark.parametrize("name", ["addpkg", "run", "create_session_run"])
def test_sign_gated_message_before_another(backend, name):
    """A message that needs the Packages setting needs it whatever follows it."""
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui(PATH, followed_by_a_send(name))
    assert e.value.status == Errors.SW_PACKAGE_TX_DISABLED


def test_sign_package_before_another_with_setting(backend, packages_enabled, scenario_navigator):
    """With the setting on, the whole transaction goes through the
    blind-signing flow, which the warning page opens."""
    payload = followed_by_a_send("addpkg")
    client = GnoCommandSender(backend)
    with client.sign_tx(PATH, payload):
        scenario_navigator.review_approve_with_warning(do_comparison=False)
    signature = unpack_sign_tx_response(client.get_async_response().data)
    assert check_signature_validity(PUBKEY, signature, payload)


def test_sign_session_before_another_with_setting(backend, packages_enabled, scenario_navigator):
    """A session that may run code, with a send after it, is reviewed in
    clear: no warning page precedes the review."""
    payload = followed_by_a_send("create_session_run")
    client = GnoCommandSender(backend)
    with client.sign_tx(PATH, payload):
        scenario_navigator.review_approve(do_comparison=False)
    signature = unpack_sign_tx_response(client.get_async_response().data)
    assert check_signature_validity(PUBKEY, signature, payload)


def test_sign_bolos_version_query_leaves_session_open(backend, scenario_navigator):
    """The SDK answers the BOLOS request for the app's name and version
    itself, between two chunks, and the session goes on to gno's signature."""
    bolos_cla, bolos_get_version = 0xB0, 0x01
    name = "send"
    rest = open_session_with_prefix(backend)
    response = backend.exchange(cla=bolos_cla, ins=bolos_get_version)
    assert b"Gno.land" in response.data
    with backend.exchange_async(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_LAST, data=rest):
        scenario_navigator.review_approve(do_comparison=False)
    assert_signed(name, unpack_sign_tx_response(backend.last_async_response.data))


def test_sign_run_at_another_path(backend):
    """A script names no path or its caller's reserved one."""
    doc = sign_bytes(VECTORS, "run")
    reserved = b'"path":"gno.land/e/' + VECTORS["address"].encode() + b'/run"'
    assert doc.count(reserved) == 1
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui(PATH, doc.replace(reserved, b'"path":"gno.land/r/demo/hello"'))
    assert e.value.status == Errors.SW_TX_PARSING_FAIL


def test_sign_second_fee_coin_refused_as_it_opens(backend):
    """The chunk that opens a second fee coin is refused, not acknowledged."""
    doc = sign_bytes(VECTORS, "send")
    coin = b'{"amount":"1000","denom":"ugnot"}'
    cut = doc.index(coin) + len(coin)
    client = GnoCommandSender(backend)
    client.sign_tx_start(PATH)
    backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_MORE, data=doc[:cut] + b",")
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_MORE, data=b"{")
    assert e.value.status == Errors.SW_TX_PARSING_FAIL
    assert_session_closed(backend, b"}")


def test_sign_empty_payload(backend):
    """An empty payload is one empty last chunk: refused, and the session closed."""
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui(PATH, b"")
    assert e.value.status == Errors.SW_TX_PARSING_FAIL
    assert_session_closed(backend, b"{}")


def test_sign_with_empty_chunks(backend, scenario_navigator):
    """A chunk may be empty, in the middle of a payload and as the last chunk
    after one that ended the document. The one in the middle is acknowledged
    with no data, and the last returns gno's signature."""
    name = "send"
    payload = sign_bytes(VECTORS, name)
    half = len(payload) // 2
    client = GnoCommandSender(backend)
    client.sign_tx_start(PATH)
    for chunk in (payload[:half], b"", payload[half:]):
        response = backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_MORE, data=chunk)
        assert response.data == b""
    # The extended-length spelling of an empty chunk.
    assert backend.exchange_raw(extended_apdu(InsType.SIGN_TX, P1.SIGN_TX_NEXT, P2.SIGN_TX_MORE, b"")).data == b""
    with backend.exchange_async(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_LAST, data=b""):
        scenario_navigator.review_approve(do_comparison=False)
    assert_signed(name, unpack_sign_tx_response(backend.last_async_response.data))


def extended_apdu(ins: int, p1: int, p2: int, data: bytes) -> bytes:
    """An extended-length APDU, the only form that carries over 255 bytes."""
    extended_length_marker = 0x00
    return bytes([CLA, ins, p1, p2, extended_length_marker]) + len(data).to_bytes(2, "big") + data


def test_sign_chunk_over_255_bytes(backend):
    """A chunk is a short APDU's data field: 255 bytes pass, 256 do not."""
    largest_chunk = 255
    doc = sign_bytes(VECTORS, "addpkg_limits")
    client = GnoCommandSender(backend)
    client.sign_tx_start(PATH)
    backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_MORE, data=doc[:largest_chunk])
    oversized = doc[largest_chunk : 2 * largest_chunk + 1]
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange_raw(extended_apdu(InsType.SIGN_TX, P1.SIGN_TX_NEXT, P2.SIGN_TX_MORE, oversized))
    assert e.value.status == Errors.SW_WRONG_APDU_LENGTH
    assert_session_closed(backend, doc[largest_chunk:][:10])


def test_sign_transport_error_leaves_session_open(backend, scenario_navigator):
    """A frame the SDK refuses on its own never reaches the app, so it does not
    close the session: the rest of the payload still gives gno's signature,
    which only the untouched parser and digest can."""
    name = "send"
    rest = open_session_with_prefix(backend)
    truncated_frame = bytes([CLA, InsType.SIGN_TX, P1.SIGN_TX_NEXT])
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange_raw(truncated_frame)
    assert e.value.status == Errors.SW_WRONG_APDU_LENGTH
    with backend.exchange_async(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_LAST, data=rest):
        scenario_navigator.review_approve(do_comparison=False)
    assert_signed(name, unpack_sign_tx_response(backend.last_async_response.data))
    backend.wait_for_home_screen()
    assert_session_closed(backend, rest)


def test_sign_second_command_during_review(backend):
    """While a review waits for the user, the SDK answers any other command
    busy without showing it to the app, and the review keeps the screen."""
    client = GnoCommandSender(backend)
    # Ragger also takes the busy answer for the reply of the exchange that is
    # still pending, so that exchange ends here, with the review on screen.
    with pytest.raises(ExceptionRAPDU) as misattributed:
        with client.sign_tx(PATH, sign_bytes(VECTORS, "send")):
            backend.wait_for_text_on_screen("Review")
            review = backend.get_current_screen_content()
            with pytest.raises(ExceptionRAPDU) as e:
                client.get_version()
            assert e.value.status == Errors.SW_COMMAND_NOT_ACCEPTED
            assert len(e.value.data) == 0
            assert backend.get_current_screen_content() == review
    assert misattributed.value.status == Errors.SW_COMMAND_NOT_ACCEPTED


def open_session_with_prefix(backend) -> bytes:
    """Opens a session and sends the first chunk of the send vector; returns
    the rest, which fits one chunk."""
    client = GnoCommandSender(backend)
    payload = sign_bytes(VECTORS, "send")
    client.sign_tx_start(PATH)
    backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_MORE, data=payload[:100])
    return payload[100:]


def assert_session_closed(backend, rest: bytes) -> None:
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_LAST, data=rest)
    assert e.value.status == Errors.SW_TX_NO_SESSION


def test_sign_refused_path_chunk_closes_session(backend):
    """A path chunk replaces the session even when the path is refused."""
    rest = open_session_with_prefix(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        GnoCommandSender(backend).sign_tx_start("m/44'/1'/0'/0/0")
    assert e.value.status == Errors.SW_INVALID_PATH
    assert_session_closed(backend, rest)


def test_sign_new_path_replaces_session(backend, scenario_navigator):
    """A path chunk in the middle of a payload starts over: the new path's
    key signs the new payload, with nothing left of the first."""
    account = VECTORS["accounts"][0]
    payload = sign_bytes(VECTORS, "send").replace(VECTORS["address"].encode(), account["address"].encode())
    open_session_with_prefix(backend)
    client = GnoCommandSender(backend)
    with client.sign_tx("m/" + account["path"], payload):
        scenario_navigator.review_approve(do_comparison=False)
    signature = unpack_sign_tx_response(client.get_async_response().data)
    assert check_signature_validity(bytes.fromhex(account["pubkey"]), signature, payload)


def test_sign_with_another_account(backend, scenario_navigator):
    """The key at the path given signs, not the default one: the signature
    verifies under the public key gno derives for that path."""
    account = VECTORS["accounts"][0]
    assert account["path"] != VECTORS["path"]
    payload = sign_bytes(VECTORS, "send").replace(VECTORS["address"].encode(), account["address"].encode())
    assert account["address"].encode() in payload
    client = GnoCommandSender(backend)
    with client.sign_tx("m/" + account["path"], payload):
        scenario_navigator.review_approve(do_comparison=False)
    signature = unpack_sign_tx_response(client.get_async_response().data)
    assert check_signature_validity(bytes.fromhex(account["pubkey"]), signature, payload)
    with pytest.raises(BadSignatureError):
        check_signature_validity(PUBKEY, signature, payload)


def test_sign_malformed_header_closes_session(backend):
    rest = open_session_with_prefix(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=0x02, p2=P2.SIGN_TX_MORE, data=rest[:10])
    assert e.value.status == Errors.SW_WRONG_P1P2
    assert_session_closed(backend, rest)


def test_sign_wrong_cla_closes_session(backend):
    rest = open_session_with_prefix(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=CLA + 1, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_MORE, data=rest[:10])
    assert e.value.status == Errors.SW_CLA_NOT_SUPPORTED
    assert_session_closed(backend, rest)


def test_sign_other_command_closes_session(backend):
    rest = open_session_with_prefix(backend)
    GnoCommandSender(backend).get_version()
    assert_session_closed(backend, rest)
