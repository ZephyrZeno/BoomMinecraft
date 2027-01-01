//! Exercise the runtime name index before and after a named JDK definition.
#![cfg(all(windows, target_arch = "x86_64"))]
use anyhow::{Context, Result};

#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn class_and_array_require_the_same_live_definition() -> Result<()> {
    let kernel = include_str!("../native/runtime/java_class_lookup.asm");
    let code = kernel
        .split_once(".code")
        .context("missing lookup kernel")?
        .1;
    let source = include_str!("fixtures/client_species.asm").replace("@LOOKUP@", code);
    client_x64::run("verify_species", &source)
}
