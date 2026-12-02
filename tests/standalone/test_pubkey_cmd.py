import pytest
from application_client.gno_command_sender import Errors, GnoCommandSender
from application_client.gno_response_unpacker import unpack_get_public_key_response
from application_client.utils import load_vectors
from ragger.error import ExceptionRAPDU

VECTORS = load_vectors()
DEFAULT_PATH = "m/" + VECTORS["path"]


def test_get_public_key_matches_gno(backend):
    """The key and address gnokey derives from the Speculos seed."""
    client = GnoCommandSender(backend)
    pubkey, address = unpack_get_public_key_response(client.get_public_key(DEFAULT_PATH).data)
    assert pubkey.hex() == VECTORS["pubkey"]
    assert address == VECTORS["address"]


def test_get_public_key_other_accounts(backend):
    """Other accounts and indices, each as gno derives it. The account and
    the index differ in every path, so swapping them would be caught."""
    client = GnoCommandSender(backend)
    assert len(VECTORS["accounts"]) == 3
    for account in VECTORS["accounts"]:
        pubkey, address = unpack_get_public_key_response(client.get_public_key("m/" + account["path"]).data)
        assert pubkey.hex() == account["pubkey"]
        assert address == account["address"]


@pytest.mark.parametrize(
    "path",
    [
        "m/44'/1'/0'/0/0",  # another coin type
        "m/44'/118'/0/0/0",  # unhardened account
        "m/44'/118'/0'/1/0",  # change branch
        "m/44'/118'/0'/0/0'",  # hardened index
        "m/45'/118'/0'/0/0",  # another purpose
    ],
)
def test_get_public_key_rejects_foreign_paths(backend, path):
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.get_public_key(path)
    assert e.value.status == Errors.SW_INVALID_PATH


@pytest.mark.parametrize("path", ["m/44'/118'/0'/0", "m/44'/118'/0'/0/0/0"])
def test_get_public_key_rejects_wrong_depth(backend, path):
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        client.get_public_key(path)
    assert e.value.status == Errors.SW_WRONG_APDU_LENGTH


def test_get_public_key_confirm_accepted(backend, scenario_navigator):
    client = GnoCommandSender(backend)
    with client.get_public_key_with_confirmation(DEFAULT_PATH):
        scenario_navigator.address_review_approve()
    pubkey, address = unpack_get_public_key_response(client.get_async_response().data)
    assert pubkey.hex() == VECTORS["pubkey"]
    assert address == VECTORS["address"]


def test_get_public_key_confirm_refused(backend, scenario_navigator):
    client = GnoCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        with client.get_public_key_with_confirmation(DEFAULT_PATH):
            scenario_navigator.address_review_reject()
    assert e.value.status == Errors.SW_DENY
    assert len(e.value.data) == 0
