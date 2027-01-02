//! Exercise the client seed pool with the production heap and Windows provider.
#![cfg(all(windows, target_arch = "x86_64"))]
use anyhow::Result;
#[path = "fixtures/client_x64.rs"]
mod client_x64;

fn exercise(fail_os_call: bool) -> Result<()> {
    let mut asm = String::new();
    if fail_os_call {
        asm.push_str("TEST_SEED_FAILURE EQU 1\n");
    }
    for module in [
        include_str!("../native/runtime/heap.asm"),
        include_str!("../native/kernels/client_windows_seed.asm.inc"),
        include_str!("../native/providers/windows_seed.asm.inc"),
        include_str!("fixtures/client_windows_seed.asm"),
    ] {
        for line in module.lines().filter(|line| {
            !line.starts_with("EXTERN boom_")
                && !line.starts_with("option ")
                && *line != "END"
                && !(fail_os_call && *line == "EXTERN BCryptGenRandom:PROC")
        }) {
            asm.push_str(line);
            asm.push('\n');
        }
    }
    asm.push_str("END\n");
    client_x64::run("verify_windows_seed", &asm)
}

#[test]
fn windows_seed_only_accepts_live_byte_arrays() -> Result<()> {
    exercise(false)
}

#[test]
fn windows_seed_returns_false_and_unlocks_if_the_os_call_fails() -> Result<()> {
    exercise(true)
}
