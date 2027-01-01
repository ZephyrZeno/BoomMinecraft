//! Exercise the actual heap bounds check and ABI2 type map with reflective reads.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::Result;
#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn reflective_array_reads_preserve_bits_check_bounds_and_widen() -> Result<()> {
    let heap = include_str!("../native/runtime/heap.asm");
    let start = heap.find("HEAP_MAGIC EQU").unwrap();
    let end = heap.find("boom_heap_contains ENDP").unwrap() + "boom_heap_contains ENDP".len();
    let heap = &heap[start..end];
    let index = include_str!("../native/runtime/runtime_type_index.asm")
        .trim_end()
        .strip_suffix("END")
        .unwrap();
    let arrays = include_str!("../native/kernels/client_arrays.asm.inc")
        .replace("@CAPACITY@", "4")
        .replace("@INT_ARRAY@", "1")
        .replace("@THROWABLE@", "3");
    let fixture = include_str!("fixtures/client_arrays.asm");
    client_x64::run(
        "verify_arrays",
        &format!("{heap}\n{index}\n{arrays}\n{fixture}"),
    )
}
