"""Sign-data documents: off-chain proofs that the signer controls an address.

They go through SIGN_TX like a transaction; the device tells them apart by
their message and reviews them as a message, never as a transaction.
"""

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
from application_client.utils import (
    check_signature_validity,
    load_vectors,
    reference_signature,
    sign_bytes,
)
from ragger.error import ExceptionRAPDU
from ragger.navigator import NavIns, NavInsID

VECTORS = load_vectors()
PATH = "m/" + VECTORS["path"]
PUBKEY = bytes.fromhex(VECTORS["pubkey"])

SIGN_DATA = ["sign_data", "sign_data_escapes"]
# Longest decoded value the device keeps for display (MAX_VALUE_LEN).
MAX_TEXT_LEN = 512

TEXT = b'"data":"Sign in to gno.land\\nnonce: 9UQVko4o"'
ORIGIN = b'"origin":"https://gno.land"'
PURPOSE = b'"purpose":"auth/SignIn"'
MESSAGE_TYPE = b'"type":"sign/MsgSignData"'


def proof_with(old: bytes, new: bytes) -> bytes:
    """The sign_data vector with one part of it replaced."""
    payload = sign_bytes(VECTORS, "sign_data")
    assert payload.count(old) == 1
    return payload.replace(old, new)


def proof_with_text(text: str) -> bytes:
    return proof_with(TEXT, b'"data":"' + text.encode("utf-8") + b'"')


@pytest.mark.parametrize("name", SIGN_DATA)
def test_sign_data(backend, scenario_navigator, name):
    client = GnoCommandSender(backend)
    payload = sign_bytes(VECTORS, name)
    with client.sign_tx(PATH, payload):
        scenario_navigator.review_approve(test_name=f"test_{name}")
    signature = unpack_sign_tx_response(client.get_async_response().data)
    assert check_signature_validity(PUBKEY, signature, payload)
    # RFC 6979 makes the signature deterministic, so it must equal gno's own.
    assert signature == reference_signature(VECTORS, name)


def test_sign_data_spaces(backend, scenario_navigator):
    """A text of spaces alone is shown as `\\x20` for each, so that one space
    and two are told apart; so are the spaces that end a line."""
    payload = proof_with_text("  \\nto you ")
    client = GnoCommandSender(backend)
    with client.sign_tx(PATH, payload):
        scenario_navigator.review_approve(test_name="test_sign_data_spaces")
    signature = unpack_sign_tx_response(client.get_async_response().data)
    assert check_signature_validity(PUBKEY, signature, payload)


def test_sign_data_rejected(backend, scenario_navigator):
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        with client.sign_tx(PATH, sign_bytes(VECTORS, "sign_data")):
            scenario_navigator.review_reject(test_name="test_sign_data_rejected")
    assert e.value.status == Errors.SW_DENY
    assert len(e.value.data) == 0
    backend.wait_for_home_screen()
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_LAST, data=b"")
    assert e.value.status == Errors.SW_TX_NO_SESSION


def test_sign_data_wrong_signer(backend):
    """Account 1 must not prove control of account 0's address."""
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui("m/44'/118'/1'/0/0", sign_bytes(VECTORS, "sign_data"))
    assert e.value.status == Errors.SW_TX_WRONG_SIGNER


@pytest.mark.parametrize(
    "old, new",
    [
        # Everything but the chain ID and the message is fixed.
        (b'"account_number":"0"', b'"account_number":"7"'),
        (b'"sequence":"0"', b'"sequence":"3"'),
        (b'"gas":"0"', b'"gas":"100000"'),
        (b'"memo":""', b'"memo":"thanks"'),
        (b'"amount":[]', b'"amount":[{"amount":"1000","denom":"ugnot"}]'),
        (b'"chain_id":"test-chain"', b'"chain_id":""'),
        # Only this message is written with "type", and never with "@type".
        (MESSAGE_TYPE, b'"type":"sign/MsgSignDoc"'),
        (MESSAGE_TYPE, b'"type":"/bank.MsgSend"'),
        (MESSAGE_TYPE, b'"@type":"sign/MsgSignData"'),
        # Every field is required, and nothing else is accepted.
        (ORIGIN + b",", b""),
        (PURPOSE + b",", b""),
        (TEXT + b",", b""),
        (PURPOSE, PURPOSE + b',"request_id":"1"'),
        # The text is non-empty, with no control character but the line feed.
        (TEXT, b'"data":""'),
        (TEXT, b'"data":"Sign in\\r\\nnonce: 1"'),
        (TEXT, b'"data":"Sign in\\tnonce: 1"'),
        (TEXT, b'"data":"Sign in\\u001b[2Jnonce: 1"'),
        (TEXT, b'"data":"Sign in\\u2028nonce: 1"'),
        # The origin is in gno's one spelling, a browser's for a page.
        (ORIGIN, b'"origin":""'),
        (ORIGIN, b'"origin":"gno.land"'),
        (ORIGIN, b'"origin":"https://gno.land/"'),
        (ORIGIN, b'"origin":"https://Gno.land"'),
        (ORIGIN, b'"origin":"https://gno.land:443"'),
        (ORIGIN, b'"origin":"https://user@gno.land"'),
        (ORIGIN, b'"origin":"https://[::ffff:127.0.0.1]"'),
        (ORIGIN, b'"origin":"https://[2001:db8:0:0:0:0:0:1]"'),
        # The purpose is a name, not a sentence.
        (PURPOSE, b'"purpose":""'),
        (PURPOSE, b'"purpose":"sign in"'),
        (PURPOSE, b'"purpose":"auth/SignIn\\nApprove: safe"'),
        (PURPOSE, b'"purpose":"' + b"a" * 65 + b'"'),
    ],
)
def test_sign_data_malformed(backend, old, new):
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui(PATH, proof_with(old, new))
    assert e.value.status == Errors.SW_TX_PARSING_FAIL


def test_sign_data_with_a_transaction_message(backend):
    """A proof never rides along with a transaction, nor with a second proof."""
    proof = sign_bytes(VECTORS, "sign_data")
    msgs_start = proof.index(b'"msgs":[') + len(b'"msgs":[')
    msgs_end = proof.index(b'],"sequence"')
    proof_msg = proof[msgs_start:msgs_end]
    send = sign_bytes(VECTORS, "send")
    send_msg = send[send.index(b'"msgs":[') + len(b'"msgs":[') : send.index(b'],"sequence"')]
    client = GnoCommandSender(backend)
    for msgs in (proof_msg + b"," + send_msg, proof_msg + b"," + proof_msg):
        with pytest.raises(ExceptionRAPDU) as e:
            client.sign_tx_no_ui(PATH, proof[:msgs_start] + msgs + proof[msgs_end:])
        assert e.value.status == Errors.SW_TX_PARSING_FAIL

    # A proof after a send, in the send's own paid transaction: the send is
    # taken, and the chunk that closes the proof's type is refused.
    end = send.index(b'],"sequence"')
    payload = send[:end] + b"," + proof_msg + send[end:]
    proof_type = payload.index(MESSAGE_TYPE) + len(MESSAGE_TYPE)
    client.sign_tx_start(PATH)
    for chunk in split_message(payload[: proof_type - 1], MAX_APDU_LEN):
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_MORE, data=chunk)
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(
            cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_MORE, data=payload[proof_type - 1 : proof_type]
        )
    assert e.value.status == Errors.SW_TX_PARSING_FAIL


# Two-byte characters are the widest on screen, at four characters a byte.
# The last differs from the rest, so a text cut short anywhere is told apart.
WIDE_CHAR, LAST_CHAR = "é", "ü"
WIDE_CHARS = MAX_TEXT_LEN // len(WIDE_CHAR.encode("utf-8")) - 1
LONGEST_TEXT = WIDE_CHAR * WIDE_CHARS + LAST_CHAR
assert len(LONGEST_TEXT.encode("utf-8")) == MAX_TEXT_LEN
# How the device shows the text: the most characters any text takes.
LONGEST_TEXT_SHOWN = "\\xc3\\xa9" * WIDE_CHARS + "\\xc3\\xbc"
assert len(LONGEST_TEXT_SHOWN) == 4 * MAX_TEXT_LEN


def test_sign_data_longest_text(backend, scenario_navigator):
    """The longest text, at its widest on screen, fits in device memory.
    Nano X has the least heap to show it. On Nano the reference screens page
    through all of it, down to its last character; touch devices show its start here
    and the rest in test_sign_data_longest_text_in_full."""
    payload = proof_with_text(LONGEST_TEXT)
    client = GnoCommandSender(backend)
    with client.sign_tx(PATH, payload):
        scenario_navigator.review_approve(test_name="test_sign_data_longest_text")
    signature = unpack_sign_tx_response(client.get_async_response().data)
    assert check_signature_validity(PUBKEY, signature, payload)


def screen_texts(backend) -> list[str]:
    return [event["text"] for event in backend.get_current_screen_content()["events"]]


def test_sign_data_longest_text_in_full(device, backend, navigator):
    """On touch devices a long value is cut short with a "More" button. Opening
    it shows the whole text, to its last character."""
    if device.is_nano:
        pytest.skip("Nano pages through the whole text in the review itself")
    more = "More"
    most_pages = 12
    payload = proof_with_text(LONGEST_TEXT)
    client = GnoCommandSender(backend)
    with client.sign_tx(PATH, payload):
        backend.wait_for_text_on_screen("Review message")
        for _ in range(most_pages):
            if more in screen_texts(backend):
                break
            navigator.navigate([NavInsID.USE_CASE_REVIEW_NEXT], screen_change_before_first_instruction=False)
        button = next(e for e in backend.get_current_screen_content()["events"] if e["text"] == more)
        centre = (button["x"] + button["w"] // 2, button["y"] + button["h"] // 2)
        navigator.navigate([NavIns(NavInsID.TOUCH, centre)], screen_change_before_first_instruction=False)

        # The details view pages through the value under its label, marking
        # each page but the last as continued. Its lines, joined, are the text.
        label, continued = "Message", "..."
        shown = ""
        for _ in range(most_pages):
            texts = screen_texts(backend)
            assert texts[0] == label
            shown += "".join(t for t in texts[1:] if t != continued)
            if continued not in texts:
                break
            navigator.navigate([NavInsID.USE_CASE_VIEW_DETAILS_NEXT], screen_change_before_first_instruction=False)
        assert shown == LONGEST_TEXT_SHOWN

        navigator.navigate(
            [NavInsID.USE_CASE_VIEW_DETAILS_EXIT, NavInsID.USE_CASE_REVIEW_NEXT, NavInsID.USE_CASE_REVIEW_CONFIRM],
            screen_change_before_first_instruction=False,
        )
    signature = unpack_sign_tx_response(client.get_async_response().data)
    assert check_signature_validity(PUBKEY, signature, payload)


def test_sign_data_text_too_long(backend):
    """A text the device cannot show whole is refused, never truncated."""
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui(PATH, proof_with_text("a" * (MAX_TEXT_LEN + 1)))
    assert e.value.status == Errors.SW_TX_TOO_LARGE
