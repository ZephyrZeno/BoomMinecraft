#![cfg(all(windows, target_arch = "x86_64"))]
use anyhow::Result;
#[path = "fixtures/client_sdk.rs"]
mod client_sdk;

#[test]
fn find_data_offsets_and_end_of_directory_match_the_windows_x64_sdk() -> Result<()> {
    let sdk = client_sdk::probe(&["WindowsFindDataAbi"])?;
    assert_eq!(sdk["ERROR_INVALID_HANDLE"], 6);
    assert_eq!(sdk["ERROR_TOO_MANY_OPEN_FILES"], 4);
    client_sdk::check_offsets(
        &sdk,
        include_str!("../native/kernels/client_find_data_abi.asm.inc"),
        5,
    )
}
