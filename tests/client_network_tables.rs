#![cfg(all(windows, target_arch = "x86_64"))]
use anyhow::Result;
#[path = "fixtures/client_sdk.rs"]
mod client_sdk;

#[test]
fn interface_offsets_match_the_windows_x64_sdk() -> Result<()> {
    let sdk = client_sdk::probe(&["NetworkInterfaceAbi", "NetworkInterfacePropertiesAbi"])?;
    assert_eq!(sdk["AF_UNSPEC"], 0);
    for row in [
        "MIB_UNICASTIPADDRESS_ROW.Address",
        "MIB_ANYCASTIPADDRESS_ROW.Address",
        "SOCKADDR_IN.sin_family",
        "SOCKADDR_IN6.sin6_family",
    ] {
        assert_eq!(sdk[row], 0, "{row}");
    }
    client_sdk::check_offsets(
        &sdk,
        include_str!("../native/kernels/client_interface_abi.asm.inc"),
        36,
    )
}
