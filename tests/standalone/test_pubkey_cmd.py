import struct

import pytest
from application_client.gno_command_sender import CLA, P1, P2, Errors, GnoCommandSender, InsType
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


HARDENED = 0x80000000
PATH_COMPONENTS = [44 | HARDENED, 118 | HARDENED, HARDENED, 0, 0]


def packed_path(count: int, components: list[int]) -> bytes:
    """A derivation path as the app reads it, with its count byte set freely."""
    return struct.pack(f">B{len(components)}I", count, *components)


# The count byte and the number of components are checked apart: each case
# has one of them right.
WRONG_DEPTHS = [
    packed_path(4, PATH_COMPONENTS[:4]),
    packed_path(6, [*PATH_COMPONENTS, 0]),
    packed_path(4, PATH_COMPONENTS),
    packed_path(6, PATH_COMPONENTS),
    packed_path(5, PATH_COMPONENTS[:4]),
    packed_path(5, [*PATH_COMPONENTS, 0]),
    packed_path(5, PATH_COMPONENTS) + b"\x00",
    b"",
]


@pytest.mark.parametrize("data", WRONG_DEPTHS)
def test_get_public_key_rejects_wrong_depth(backend, data):
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=CLA, ins=InsType.GET_PUBLIC_KEY, p1=P1.PUBKEY_SILENT, data=data)
    assert e.value.status == Errors.SW_WRONG_APDU_LENGTH


@pytest.mark.parametrize("data", WRONG_DEPTHS)
def test_sign_rejects_wrong_depth(backend, data):
    """The path chunk of SIGN_TX is read the same way."""
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_FIRST, p2=P2.SIGN_TX_MORE, data=data)
    assert e.value.status == Errors.SW_WRONG_APDU_LENGTH


def test_packed_path_is_the_clients(backend):
    """The well-formed path these cases start from is the one the app accepts."""
    response = backend.exchange(cla=CLA, ins=InsType.GET_PUBLIC_KEY, p1=P1.PUBKEY_SILENT, data=packed_path(5, PATH_COMPONENTS))
    pubkey, _ = unpack_get_public_key_response(response.data)
    assert pubkey.hex() == VECTORS["pubkey"]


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
