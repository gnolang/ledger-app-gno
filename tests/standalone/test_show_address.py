"""The home screen's "Show address": the user types an account and an address
index, and the device shows the address at m/44'/118'/<account>'/0/<index>,
with no host involved."""

import pytest
from application_client.gno_command_sender import CLA, P1, P2, Errors, GnoCommandSender, InsType
from application_client.gno_response_unpacker import unpack_get_public_key_response, unpack_sign_tx_response
from application_client.navigation import leave_keypad, open_show_address, type_digits
from application_client.utils import load_vectors, reference_signature, sign_bytes
from ragger.error import ExceptionRAPDU
from ragger.navigator import NavInsID

VECTORS = load_vectors()

MAX_DIGITS = 7


def address_at(backend, account: int, index: int) -> str:
    """The address GET_PUBLIC_KEY returns for the same path."""
    client = GnoCommandSender(backend)
    _, address = unpack_get_public_key_response(client.get_public_key(f"m/44'/118'/{account}'/0/{index}").data)
    return address


def enter(device, backend, navigator, account: str, index: str, path=None, test_name=None) -> None:
    """Types the account, then the index, from the home screen. Returns as the
    index keypad validates, leaving the next screen for the caller to wait for."""
    backend.wait_for_home_screen()
    instructions = open_show_address(device) + type_digits(device, account) + type_digits(device, index)
    if test_name is None:
        navigator.navigate(
            instructions,
            screen_change_before_first_instruction=False,
            screen_change_after_last_instruction=False,
        )
    else:
        navigator.navigate_and_compare(
            path,
            test_name,
            instructions,
            screen_change_before_first_instruction=False,
            screen_change_after_last_instruction=False,
        )


def review_text(device, backend, navigator) -> str:
    """Pages through the address review up to its confirmation, returning
    everything shown on the way as one string."""
    backend.wait_for_text_on_screen("Verify Gno.land")
    seen = []
    for _ in range(10):
        texts = [e["text"] for e in backend.get_current_screen_content()["events"]]
        seen += texts
        if "Confirm" in texts:
            return "".join(seen)
        navigator.navigate(
            [NavInsID.RIGHT_CLICK if device.is_nano else NavInsID.SWIPE_CENTER_TO_LEFT],
            screen_change_before_first_instruction=False,
        )
    raise AssertionError(f"no confirmation page, saw {seen}")


def test_show_address_accepted(device, backend, navigator, scenario_navigator, default_screenshot_path, test_name):
    enter(device, backend, navigator, "3", "7", default_screenshot_path, f"{test_name}/keypad")
    scenario_navigator.address_review_approve()
    backend.wait_for_home_screen()


def test_show_address_rejected(device, backend, navigator, scenario_navigator):
    enter(device, backend, navigator, "3", "7")
    scenario_navigator.address_review_reject()
    backend.wait_for_home_screen()


@pytest.mark.parametrize(
    "account_digits, index_digits, account, index",
    [
        ("0", "0", 0, 0),
        ("0", "1", 0, 1),
        ("1", "0", 1, 0),
        ("003", "007", 3, 7),
        ("9" * MAX_DIGITS, "9" * MAX_DIGITS, int("9" * MAX_DIGITS), int("9" * MAX_DIGITS)),
    ],
)
def test_show_address_matches_get_public_key(device, backend, navigator, account_digits, index_digits, account, index):
    expected = address_at(backend, account, index)
    enter(device, backend, navigator, account_digits, index_digits)
    shown = review_text(device, backend, navigator)
    assert expected in shown
    assert f"m/44'/118'/{account}'/0/{index}" in shown


def test_show_address_matches_gno(device, backend, navigator):
    """The address gno derives, not one read back from the device. The account
    and the index differ, so swapping them would be caught."""
    account = VECTORS["accounts"][0]
    assert account["path"] == "44'/118'/1'/0/2"
    enter(device, backend, navigator, "1", "2")
    shown = review_text(device, backend, navigator)
    assert account["address"] in shown
    assert "m/44'/118'/1'/0/2" in shown


def test_show_address_leaves_a_session_as_it_is(device, backend, navigator, scenario_navigator):
    """A chunk answered busy during the flow was not processed and did not
    close the session: resent after the flow, it leads to gno's signature,
    which only the untouched parser and digest can."""
    name = "send"
    payload = sign_bytes(VECTORS, name)
    first_chunk_len = 100
    client = GnoCommandSender(backend)
    client.sign_tx_start("m/" + VECTORS["path"])
    backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_MORE, data=payload[:first_chunk_len])
    rest = payload[first_chunk_len:]
    backend.wait_for_home_screen()
    navigator.navigate(open_show_address(device), screen_change_before_first_instruction=False)
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_LAST, data=rest)
    assert e.value.status == Errors.SW_COMMAND_NOT_ACCEPTED
    navigator.navigate(leave_keypad(device), screen_change_before_first_instruction=False)
    backend.wait_for_home_screen()
    with backend.exchange_async(cla=CLA, ins=InsType.SIGN_TX, p1=P1.SIGN_TX_NEXT, p2=P2.SIGN_TX_LAST, data=rest):
        scenario_navigator.review_approve(do_comparison=False)
    signature = unpack_sign_tx_response(backend.last_async_response.data)
    assert signature == reference_signature(VECTORS, name)


def test_show_address_keeps_the_screen(device, backend, navigator):
    """While the flow is on screen every host command is answered busy, so
    none can put its own review in place of the user's."""
    client = GnoCommandSender(backend)
    account = VECTORS["accounts"][0]
    backend.wait_for_home_screen()
    navigator.navigate(open_show_address(device), screen_change_before_first_instruction=False)
    for command in (client.get_version, lambda: client.get_public_key("m/" + VECTORS["path"])):
        with pytest.raises(ExceptionRAPDU) as e:
            command()
        assert e.value.status == Errors.SW_COMMAND_NOT_ACCEPTED
    with pytest.raises(ExceptionRAPDU) as e:
        with client.get_public_key_with_confirmation("m/" + VECTORS["path"]):
            pass
    assert e.value.status == Errors.SW_COMMAND_NOT_ACCEPTED
    # The flow goes on with what the user types, and still shows their address.
    navigator.navigate(
        type_digits(device, "1") + type_digits(device, "2"),
        screen_change_before_first_instruction=False,
        screen_change_after_last_instruction=False,
    )
    shown = review_text(device, backend, navigator)
    assert account["address"] in shown
    with pytest.raises(ExceptionRAPDU) as e:
        client.get_version()
    assert e.value.status == Errors.SW_COMMAND_NOT_ACCEPTED
    # review_text stopped on the confirmation page.
    confirm = NavInsID.BOTH_CLICK if device.is_nano else NavInsID.USE_CASE_ADDRESS_CONFIRMATION_CONFIRM
    navigator.navigate([confirm], screen_change_before_first_instruction=False)
    backend.wait_for_home_screen()
    # Back on the home screen, commands are served again.
    assert address_at(backend, 0, 0) == VECTORS["address"]


def type_full_keypad(device, navigator, digits: str) -> None:
    """Fills a keypad with `digits`, tries an extra digit, then validates."""
    navigator.navigate(
        type_digits(device, digits, validate=False),
        screen_change_before_first_instruction=False,
    )
    # The keypad is full. Nano redraws its cursor; touch screens don't change.
    navigator.navigate(
        type_digits(device, "8", typed=MAX_DIGITS, validate=False),
        screen_change_before_first_instruction=False,
        screen_change_after_last_instruction=device.is_nano,
    )
    navigator.navigate(
        type_digits(device, "", typed=MAX_DIGITS + 1),
        screen_change_before_first_instruction=False,
        screen_change_after_last_instruction=False,
    )


def test_show_address_ignores_extra_digits(device, backend, navigator):
    expected = address_at(backend, 1234567, 7654321)
    backend.wait_for_home_screen()
    navigator.navigate(open_show_address(device), screen_change_before_first_instruction=False)
    type_full_keypad(device, navigator, "1234567")
    type_full_keypad(device, navigator, "7654321")
    shown = review_text(device, backend, navigator)
    assert expected in shown
    assert "m/44'/118'/1234567'/0/7654321" in shown


def test_show_address_back_to_home(device, backend, navigator):
    backend.wait_for_home_screen()
    navigator.navigate(
        open_show_address(device) + leave_keypad(device),
        screen_change_before_first_instruction=False,
    )
    backend.wait_for_home_screen()
    # The app still answers commands afterwards.
    assert address_at(backend, 0, 0).startswith("g1")


def test_show_address_back_to_account(device, backend, navigator):
    """Leaving the index keypad returns to the account keypad, where a new
    account can be typed."""
    expected = address_at(backend, 2, 4)
    backend.wait_for_home_screen()
    navigator.navigate(
        open_show_address(device) + type_digits(device, "5") + leave_keypad(device),
        screen_change_before_first_instruction=False,
    )
    navigator.navigate(
        type_digits(device, "2") + type_digits(device, "4"),
        screen_change_before_first_instruction=False,
        screen_change_after_last_instruction=False,
    )
    shown = review_text(device, backend, navigator)
    assert expected in shown
    assert "m/44'/118'/2'/0/4" in shown
