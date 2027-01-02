//! Check the named definition gate with synthetic Java argument slots and
//! trace frames. The fixture only supplies the surrounding runtime services.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::{Context, Result};

#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn proxy_definition_requires_live_identity_and_defers_initialization() -> Result<()> {
    let helpers = include_str!("../native/kernels/client_hidden.asm.inc");
    let first = helpers
        .find("hf_typed PROC")
        .context("missing type check")?;
    let end = helpers
        .find("hf_define PROC")
        .context("missing hidden entry")?;
    let mut source = include_str!("fixtures/client_proxy.asm")
        .replace(
            "@CHECKS@",
            &format!(
                "{}\n{}",
                include_str!("../native/kernels/java_stack_budget.asm.inc"),
                &helpers[first..end]
            ),
        )
        .replace(
            "@KERNEL@",
            include_str!("../native/kernels/client_proxy.asm.inc"),
        )
        .replace("@PF_ROUTE@", " DWORD 41,4,52,5")
        .replace("@PF_DATA@", "")
        .replace(
            "@PF_TABLE@",
            " QWORD OFFSET expected, OFFSET class_state\n DWORD 50,2,1,0,18,128,8,0",
        );
    for (tag, id) in [
        ("HF_STRING", 3),
        ("HF_BYTES_ID", 4),
        ("HF_VALUE", 0),
        ("HF_CODER", 8),
        ("PF_NATIVE", 40),
        ("PF_MODULE_NAME", 8),
        ("PF_COUNT", 1),
        ("PF_CALL_DEPTH", 1024),
        ("PF_LOADERS", 3),
        ("PF_BYTES_ID", 4),
    ] {
        source = source.replace(&format!("@{tag}@"), &id.to_string());
    }
    client_x64::run("verify_proxy", &source)
}
