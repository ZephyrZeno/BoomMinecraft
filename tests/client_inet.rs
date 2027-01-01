//! Prove cleanup and address availability with deterministic Winsock responses.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::{Context, Result};
#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn address_metadata_precedes_platform_use_and_leases_guard_shutdown() -> Result<()> {
    let cache = include_str!("../native/runtime/inet_address.asm")
        .split_once("boom_inet_address_init PROC FRAME")
        .context("address cache procedure")?
        .1
        .split_once("boom_inet_address_init ENDP")
        .context("address cache end")?
        .0;
    let mut source = include_str!("fixtures/client_inet.asm").replace("; CACHE_BODY", cache);
    for kernel in [
        include_str!("../native/providers/builtin_net_platform.asm.inc"),
        include_str!("../native/providers/inet_availability.asm.inc"),
        include_str!("../native/kernels/client_inet.asm.inc"),
    ] {
        for line in kernel.lines().filter(|s| !s.starts_with("EXTERN ")) {
            source.push_str(line);
            source.push('\n');
        }
    }
    source.push_str("END\n");
    client_x64::run("test_inet", &source)
}
