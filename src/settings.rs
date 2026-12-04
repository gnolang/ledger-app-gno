use core::ffi::CStr;
use ledger_device_sdk::nvm::*;

/// Index of the switch allowing transactions that carry source code
/// (`m_addpkg`, `m_run`), which cannot be reviewed on the device, and
/// sessions that may run scripts. NVM starts zeroed, so it is off until the
/// user turns it on.
pub const SETTING_PACKAGE_TX: usize = 0;

// Each text fits one line of a Nano screen: a longer one changes the page
// the switch is on.
pub const SETTINGS_STRINGS: [[&CStr; 2]; 1] = [[c"Packages", c"Allow code and script sessions"]];

const SETTINGS_SIZE: usize = 10;
// Places the settings in NVM and not in RAM.
ledger_device_sdk::nvm_data! {
    static mut DATA: AtomicStorage<[u8; SETTINGS_SIZE]> = AtomicStorage::new(&[0u8; SETTINGS_SIZE]);
}

#[derive(Clone, Copy)]
pub struct Settings;

impl Default for Settings {
    fn default() -> Self {
        Settings
    }
}

impl Settings {
    /// The settings as stored. A store that was never written, as a freshly
    /// loaded app's can be, is first given its zeroes: reading it otherwise
    /// panics in the SDK.
    fn stored() -> [u8; SETTINGS_SIZE] {
        let data = &raw mut DATA;
        // SAFETY: the app is single-threaded and nothing else holds DATA.
        let storage = unsafe { (*data).get_mut() };
        *storage.get_or_init(&[0u8; SETTINGS_SIZE])
    }

    #[allow(unused)]
    pub fn get_element(&self, index: usize) -> u8 {
        Self::stored()[index]
    }

    #[allow(unused)]
    pub fn set_element(&self, index: usize, value: u8) {
        let mut updated_data = Self::stored();
        let data = &raw mut DATA;
        // SAFETY: as in `stored`.
        let storage = unsafe { (*data).get_mut() };
        updated_data[index] = value;
        unsafe {
            storage.update(&updated_data);
        }
    }
}
