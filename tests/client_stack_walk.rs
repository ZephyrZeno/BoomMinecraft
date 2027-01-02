//! Make two real Windows threads overlap while the Class walker has published
//! both cursors. The test owns the metadata and the doStackWalk callback.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::Result;

#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn concurrent_class_walks_keep_distinct_cursors_and_unwind_both_callbacks() -> Result<()> {
    run_walk("")
}

#[test]
fn concurrent_callers_skip_verified_lambda_frames_in_both_batches() -> Result<()> {
    run_walk("SW_CLIENT_LAMBDA_ROWS EQU 5\n")
}

fn run_walk(options: &str) -> Result<()> {
    let kernel = include_str!("../native/providers/stack_walk_class_only_v2.asm.inc");
    let fixture = include_str!("fixtures/client_stack_walk.asm");
    client_x64::run(
        "test_walk",
        &format!(
            "{options}{}",
            fixture.replace("; INSERT_WALK_KERNEL", kernel)
        ),
    )
}
