//! Drive the real address list reducer with deterministic WinSock records.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::Result;
#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn resolver_orders_deduplicates_and_releases_platform_rows() -> Result<()> {
    let query = include_str!("../native/providers/inet_resolver_query.asm.inc")
        .lines()
        .filter(|s| !s.starts_with("EXTERN "))
        .collect::<Vec<_>>()
        .join("\n");
    let source = include_str!("fixtures/client_resolver.asm").replace("; QUERY_KERNEL", &query);
    client_x64::run("test_resolver", &source)
}
