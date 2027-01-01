//! Exercise the client metadata decoder and the shared stack element provider.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::Result;
#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn stack_elements_resolve_packed_lines_and_reject_invalid_backtraces() -> Result<()> {
    let provider = include_str!("../native/providers/stack_trace_elements.asm.inc")
        .lines()
        .filter(|line| !line.starts_with("EXTERN ") && !line.starts_with("option "))
        .collect::<Vec<_>>()
        .join("\n");
    let source = include_str!("fixtures/client_stack_elements.asm")
        .replace(
            "; CLIENT_LOOKUP",
            include_str!("../native/kernels/client_stack_elements.asm.inc"),
        )
        .replace("; ELEMENT_PROVIDER", &provider);
    client_x64::run("test_elements", &source)
}
