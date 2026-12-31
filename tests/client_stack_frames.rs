//! Execute both first and subsequent StackFrameInfo fills in Windows x64.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::Result;
#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn ordinary_walks_share_tokens_and_publish_only_complete_frames() -> Result<()> {
    let cursor = include_str!("../native/providers/stack_walk_class_only_v2.asm.inc");
    let frame = include_str!("../native/kernels/client_stack_frames.asm.inc")
        .replace("@FRAME@", "1")
        .replace("@MEMBER@", "2")
        .replace("@TOKEN@", "3");
    let source = include_str!("fixtures/client_stack_frames.asm")
        .replace("; INSERT_WALK_KERNEL", cursor)
        .replace("; INSERT_FRAME_KERNEL", &frame);
    client_x64::run("test_frames", &source)
}
