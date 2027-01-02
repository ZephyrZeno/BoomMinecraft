//! The channel provider uses the production heap, class initializer,
//! java.io descriptor registration and Windows system calls.
#![cfg(all(windows, target_arch = "x86_64"))]
use anyhow::Result;
#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn windows_channels_share_registered_descriptors_and_preserve_handle_bits() -> Result<()> {
    let input = include_str!("../native/providers/file_input_readonly.asm.inc");
    let start = input.find("fir_registration PROC PRIVATE").unwrap();
    let end = input.find("fir_registration ENDP").unwrap() + "fir_registration ENDP".len();
    let mut asm = String::from(
        "FIR_FD_INT EQU 16\nFIR_FD_HANDLE EQU 8\nFIR_FD_APPEND EQU 20\nEXTERN GetSystemInfo:PROC\n",
    );
    for module in [
        include_str!("../native/runtime/heap.asm"),
        include_str!("../native/runtime/objects.asm"),
        include_str!("../native/runtime/classes32.asm"),
        include_str!("../native/runtime/file_descriptors.asm"),
        &input[start..end],
        include_str!("../native/providers/windows_file_channels.asm.inc"),
        include_str!("fixtures/client_file_channels.asm"),
    ] {
        for line in module.lines().filter(|line| {
            !line.starts_with("EXTERN boom_") && !line.starts_with("option ") && *line != "END"
        }) {
            asm.push_str(line);
            asm.push('\n');
        }
    }
    asm.push_str("END\n");
    client_x64::run("verify_file_channels", &asm)
}
