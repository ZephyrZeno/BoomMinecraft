//! The actual access stack walk and domain publisher run against a small
//! synthetic heap. Only Java callbacks and VM imports are supplied here.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::{Context, Result};

#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn stack_domains_require_a_verified_source_and_canonical_publication() -> Result<()> {
    let access = include_str!("../native/providers/normal_access.asm.inc")
        .lines()
        .filter(|line| !line.starts_with("EXTERN boom_"))
        .collect::<Vec<_>>()
        .join("\n");
    let domains = include_str!("../native/kernels/client_domains.asm.inc");
    let first = domains
        .find("boom_client_class_domain PROC")
        .context("missing domain publisher")?;
    let last = "cd_stack_domain ENDP";
    let end = domains
        .find(last)
        .context("missing stack domain resolver")?
        + last.len();
    let kernel = domains[first..end].replace("@CD_LOADER@", "1");
    let fixture = include_str!("fixtures/client_access_domains.asm");
    client_x64::run(
        "verify_access_domains",
        &format!("CLIENT_ACCESS_DOMAINS EQU 1\n{access}\n{kernel}\n{fixture}"),
    )
}
