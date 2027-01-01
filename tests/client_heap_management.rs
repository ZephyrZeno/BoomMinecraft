//! The original JDK factories are exercised in the launch diagnostic. This
//! fixture isolates failure paths while using the actual heap and type checks.
#![cfg(all(windows, target_arch = "x86_64"))]
use anyhow::Result;
#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn memory_beans_use_traced_reference_arrays_and_preserve_pending_failures() -> Result<()> {
    let mut asm = String::new();
    for module in [
        include_str!("../native/runtime/heap.asm"),
        include_str!("../native/runtime/types.asm"),
        include_str!("../native/runtime/runtime_types.asm"),
        include_str!("../native/runtime/typed_arrays.asm"),
        include_str!("../native/providers/management_memory.asm.inc"),
    ] {
        for line in module.lines().filter(|line| {
            !line.starts_with("EXTERN boom_") && !line.starts_with("option ") && *line != "END"
        }) {
            asm.push_str(line);
            asm.push('\n');
        }
    }
    asm.push_str(include_str!("fixtures/client_heap_management.asm"));
    client_x64::run("verify_memory_beans", &asm)
}
