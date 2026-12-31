//! Exercise the real code source and signer kernels. The fixture supplies
//! constructor callbacks and records their arguments, never a trust decision.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::{Context, Result};

#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn signed_sources_require_the_complete_ordered_chain() -> Result<()> {
    let domains = include_str!("../native/kernels/client_domains.asm.inc");
    let end = "cd_from_source ENDP";
    let mut kernel =
        domains[..domains.find(end).context("missing code source factory")? + end.len()].to_owned();
    kernel.push('\n');
    kernel.push_str(include_str!("../native/kernels/client_signers.asm.inc"));
    for (tag, id) in [
        ("CD_URI", 1),
        ("CD_SOURCE", 2),
        ("CD_NEW_URI", 1),
        ("CD_TO_URL", 2),
        ("CD_NEW_SOURCE", 3),
        ("CD_GET_DOMAIN", 4),
        ("CS_X509", 3),
        ("CS_PATH", 4),
        ("CS_SIGNER", 5),
        ("CS_BYTES", 6),
        ("CS_CERT_ARRAY", 7),
        ("CS_SIGNER_ARRAY", 8),
        ("CS_NEW_X509", 5),
        ("CS_NEW_PATH", 6),
        ("CS_NEW_SIGNER", 7),
        ("CS_LIST", 8),
    ] {
        kernel = kernel.replace(&format!("@{tag}@"), &id.to_string());
    }
    let fixture = include_str!("fixtures/client_signers.asm");
    client_x64::run("verify_signers", &format!("{kernel}\n{fixture}"))
}
