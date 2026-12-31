//! Execute both metadata providers with a small checked mirror directory.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::Result;
#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn class_attributes_return_independent_arrays_and_compact_strings() -> Result<()> {
    let raw = include_str!("../native/providers/class_raw_annotations.asm.inc")
        .lines()
        .filter(|s| !s.starts_with("EXTERN "))
        .collect::<Vec<_>>()
        .join("\n");
    let signature = include_str!("../native/providers/class_generic_signature.asm.inc");
    let fixture = include_str!("fixtures/client_class_attributes.asm");
    client_x64::run(
        "verify_class_attributes",
        &format!("{raw}\n{signature}\n{fixture}"),
    )
}
