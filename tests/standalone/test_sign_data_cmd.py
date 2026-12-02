"""Sign-data documents: off-chain proofs that the signer controls an address.

They go through SIGN_TX like a transaction; the device tells them apart by
their message and reviews them as a message, never as a transaction.
"""

import pytest
from application_client.gno_command_sender import Errors, GnoCommandSender
from application_client.gno_response_unpacker import unpack_sign_tx_response
from application_client.utils import (
    check_signature_validity,
    load_vectors,
    reference_signature,
    sign_bytes,
)
from ragger.error import ExceptionRAPDU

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


def test_sign_data_rejected(backend, scenario_navigator):
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        with client.sign_tx(PATH, sign_bytes(VECTORS, "sign_data")):
            scenario_navigator.review_reject(test_name="test_sign_data_rejected")
    assert e.value.status == Errors.SW_DENY
    assert len(e.value.data) == 0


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
        # The origin is exactly what a browser writes for a page.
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
    for msgs in (proof_msg + b"," + send_msg, send_msg + b"," + proof_msg, proof_msg + b"," + proof_msg):
        with pytest.raises(ExceptionRAPDU) as e:
            client.sign_tx_no_ui(PATH, proof[:msgs_start] + msgs + proof[msgs_end:])
        assert e.value.status == Errors.SW_TX_PARSING_FAIL


def test_sign_data_longest_text(backend, scenario_navigator):
    """The longest text, at its widest on screen, fits in device memory.
    Nano X has the least heap to show it."""
    wide_char = "é"
    text = wide_char * (MAX_TEXT_LEN // len(wide_char.encode("utf-8")))
    payload = proof_with_text(text)
    client = GnoCommandSender(backend)
    with client.sign_tx(PATH, payload):
        scenario_navigator.review_approve(do_comparison=False)
    signature = unpack_sign_tx_response(client.get_async_response().data)
    assert check_signature_validity(PUBKEY, signature, payload)


def test_sign_data_text_too_long(backend):
    """A text the device cannot show whole is refused, never truncated."""
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_tx_no_ui(PATH, proof_with_text("a" * (MAX_TEXT_LEN + 1)))
    assert e.value.status == Errors.SW_TX_TOO_LARGE
