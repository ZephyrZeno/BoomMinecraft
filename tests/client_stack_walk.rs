//! Make two real Windows threads overlap while the Class walker has published
//! both cursors. The test owns the metadata and the doStackWalk callback.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::Result;

#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn concurrent_class_walks_keep_distinct_cursors_and_unwind_both_callbacks() -> Result<()> {
    let kernel = include_str!("../native/providers/stack_walk_class_only_v2.asm.inc");
    let fixture = include_str!("fixtures/client_stack_walk.asm");
    client_x64::run(
        "test_walk",
        &fixture.replace("; INSERT_WALK_KERNEL", kernel),
    )
}
