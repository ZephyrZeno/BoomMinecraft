//! Exercise the client SCEX table and providers with small VM and JDK fixtures.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::Result;

#[path = "fixtures/client_x64.rs"]
mod client_x64;

#[test]
fn failed_initializers_retain_the_cause_and_allocate_fresh_lookup_errors() -> Result<()> {
    let mut pool = include_str!("../native/kernels/client_init_errors.asm.inc").to_owned();
    for (tag, id) in [
        ("THROWABLE", 1),
        ("ERROR", 2),
        ("EIIE", 3),
        ("NCDF", 4),
        ("WRAP", 5),
        ("MISSING", 6),
        ("INIT_CAUSE", 7),
    ] {
        pool = pool.replace(&format!("@{tag}@"), &id.to_string());
    }
    let provider = include_str!("../native/providers/normal_exception_initialization.asm.inc")
        .lines()
        .filter(|line| !line.starts_with("EXTERN boom_"))
        .collect::<Vec<_>>()
        .join("\n");
    let fixture = include_str!("fixtures/client_init_errors.asm");
    client_x64::run(
        "verify_init_errors",
        &format!("{pool}\n{provider}\n{fixture}"),
    )
}
