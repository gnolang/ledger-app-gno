/*****************************************************************************
 *   Ledger App Gno.land.
 *   Derived from Ledger App Boilerplate Rust, (c) 2023 Ledger SAS.
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *****************************************************************************/
use crate::AppSW;
use ledger_device_sdk::io::{Command, CommandResponse};

/// The crate version as `major.minor.patch`, one byte each. A version that
/// does not fit, or that carries a pre-release or build suffix, fails the
/// build, since GET_VERSION could not report it.
const VERSION: [u8; 3] = match parse_version(env!("CARGO_PKG_VERSION").as_bytes()) {
    Some(version) => version,
    None => panic!("the crate version must be three numbers from 0 to 255"),
};

pub fn handler_get_version(command: Command<'_>) -> Result<CommandResponse<'_>, AppSW> {
    if !command.get_data().is_empty() {
        return Err(AppSW::WrongApduLength);
    }
    let mut response = command.into_response();
    response.append(&VERSION)?;
    Ok(response)
}

/// Parses exactly three dot-separated decimal numbers, each fitting a byte.
const fn parse_version(input: &[u8]) -> Option<[u8; 3]> {
    let mut version = [0u8; 3];
    let mut component = 0;
    let mut digits = 0;
    let mut value: u16 = 0;
    let mut i = 0;
    while i <= input.len() {
        // The end of the input closes the last component like a dot.
        if i == input.len() || input[i] == b'.' {
            if digits == 0 || component == version.len() {
                return None;
            }
            version[component] = value as u8;
            component += 1;
            digits = 0;
            value = 0;
        } else if input[i].is_ascii_digit() {
            value = value * 10 + (input[i] - b'0') as u16;
            digits += 1;
            if value > u8::MAX as u16 {
                return None;
            }
        } else {
            return None;
        }
        i += 1;
    }
    if component == version.len() {
        Some(version)
    } else {
        None
    }
}

// The parser is only run by the compiler, on the crate's own version: these
// are its tests.
const _: () = {
    assert!(matches!(parse_version(b"0.1.0"), Some([0, 1, 0])));
    assert!(matches!(parse_version(b"255.0.19"), Some([255, 0, 19])));
    assert!(parse_version(b"1.256.0").is_none());
    assert!(parse_version(b"1.2").is_none());
    assert!(parse_version(b"1.2.3.4").is_none());
    assert!(parse_version(b"1.2.3-rc.1").is_none());
    assert!(parse_version(b"1..3").is_none());
    assert!(parse_version(b"").is_none());
};
