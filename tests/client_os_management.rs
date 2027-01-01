//! Win64 operating system measurements and CPU sample arithmetic.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::Result;

#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn operating_system_requires_a_loaded_extension_and_reads_real_process_data() -> Result<()> {
    let kernel = include_str!("../native/providers/management_os.asm.inc");
    let cases = include_str!("fixtures/client_os_management.asm");
    client_x64::run("verify_os_measurements", &format!("{kernel}\n{cases}"))
}
