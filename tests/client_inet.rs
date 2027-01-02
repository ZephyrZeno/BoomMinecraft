//! Prove cleanup and address availability with deterministic Winsock responses.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::{Context, Result};
#[path = "fixtures/client_x64.rs"]
mod client_x64;

fn address_initializer() -> Result<&'static str> {
    let cache = include_str!("../native/runtime/inet_address.asm")
        .split_once("boom_inet_address_init PROC FRAME")
        .context("address cache procedure")?
        .1
        .split_once("boom_inet_address_init ENDP")
        .context("address cache end")?
        .0;
    Ok(cache)
}

#[test]
fn address_metadata_precedes_platform_use_and_leases_guard_shutdown() -> Result<()> {
    let cache = address_initializer()?;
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

#[test]
fn network_interface_metadata_is_published_after_all_address_stages() -> Result<()> {
    let init = format!(
        ".code\nboom_inet_address_init PROC FRAME{}boom_inet_address_init ENDP",
        address_initializer()?
    );
    let mut source = String::new();
    for module in [
        include_str!("../native/runtime/classes32.asm"),
        &init,
        include_str!("../native/providers/network_interface_init.asm.inc"),
        include_str!("fixtures/client_network_init.asm"),
    ] {
        for line in module.lines().filter(|line| {
            !line.starts_with("EXTERN boom_") && !line.starts_with("option ") && *line != "END"
        }) {
            source.push_str(line);
            source.push('\n');
        }
    }
    source.push_str("END\n");
    client_x64::run("verify_network_init", &source)
}
