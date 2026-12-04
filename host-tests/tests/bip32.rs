use host_tests::bip32::Bip32Path;
use host_tests::AppSW;

const HARDENED: u32 = 0x8000_0000;

fn encoded(components: &[u32]) -> Vec<u8> {
    let mut out = vec![components.len() as u8];
    for c in components {
        out.extend(c.to_be_bytes());
    }
    out
}

fn parsed(components: &[u32]) -> Result<Vec<u32>, AppSW> {
    Bip32Path::try_from(&encoded(components)[..]).map(|p| p.as_ref().to_vec())
}

#[test]
fn only_a_tm2_account_path_is_taken() {
    let good = [44 | HARDENED, 118 | HARDENED, 7 | HARDENED, 0, 9];
    assert_eq!(parsed(&good), Ok(good.to_vec()));
    // The largest account and index.
    let last = [44 | HARDENED, 118 | HARDENED, u32::MAX, 0, HARDENED - 1];
    assert_eq!(parsed(&last), Ok(last.to_vec()));

    // Each component, wrong on its own.
    for (at, value) in [
        (0, 44),
        (0, 43 | HARDENED),
        (1, 118),
        (1, 60 | HARDENED),
        (2, 7),
        (2, HARDENED - 1),
        (3, 1),
        (3, HARDENED),
        (4, HARDENED),
        (4, u32::MAX),
    ] {
        let mut path = good;
        path[at] = value;
        assert_eq!(parsed(&path), Err(AppSW::InvalidPath), "{at}: {value:#x}");
    }
}

#[test]
fn a_path_has_five_components_and_nothing_else() {
    let good = [44 | HARDENED, 118 | HARDENED, HARDENED, 0, 0];
    let bytes = encoded(&good);
    assert!(Bip32Path::try_from(&bytes[..]).is_ok());
    for wrong in [
        &bytes[..0],
        &bytes[..1],
        &bytes[..bytes.len() - 1],
        &[&bytes[..], &[0]].concat()[..],
        &encoded(&good[..4])[..],
        &encoded(&[good[0], good[1], good[2], good[3], good[4], 0])[..],
    ] {
        assert_eq!(
            Bip32Path::try_from(wrong).err(),
            Some(AppSW::WrongApduLength),
            "{wrong:x?}"
        );
    }
    // A count that disagrees with the bytes that follow.
    let mut miscounted = bytes.clone();
    miscounted[0] = 4;
    assert_eq!(
        Bip32Path::try_from(&miscounted[..]).err(),
        Some(AppSW::WrongApduLength)
    );
}

#[test]
fn a_typed_account_and_index_make_the_same_path() {
    let path = Bip32Path::address(7, 9).ok().unwrap();
    assert_eq!(
        path.as_ref(),
        [44 | HARDENED, 118 | HARDENED, 7 | HARDENED, 0, 9]
    );
    assert!(Bip32Path::address(HARDENED - 1, HARDENED - 1).is_ok());
    assert_eq!(
        Bip32Path::address(HARDENED, 0).err(),
        Some(AppSW::InvalidPath)
    );
    assert_eq!(
        Bip32Path::address(0, HARDENED).err(),
        Some(AppSW::InvalidPath)
    );
}
