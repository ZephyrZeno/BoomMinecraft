//! Assemble and run a self-contained Windows x64 fixture without a console.
use anyhow::{Result, ensure};
use boom_minecraft::tools::msvc_command;
use std::{fs, os::windows::process::CommandExt, process::Command};

#[allow(dead_code)]
pub fn run(entry: &str, source: &str) -> Result<()> {
    check(entry, source, |_, run| {
        assert_eq!(run.status.code(), Some(0), "failed {entry} case");
        Ok(())
    })
}

pub fn check(
    entry: &str,
    source: &str,
    verify: impl FnOnce(&std::path::Path, &std::process::Output) -> Result<()>,
) -> Result<()> {
    let dir = tempfile::tempdir()?;
    fs::write(
        dir.path().join("init.asm"),
        format!("option casemap:none\n{source}"),
    )?;
    let entry_arg = format!("/entry:{entry}");
    for (tool, args) in [
        ("ml64.exe", &["/nologo", "/c", "init.asm"][..]),
        (
            "link.exe",
            &[
                "/nologo",
                "/nodefaultlib",
                "/machine:x64",
                "/subsystem:console",
                &entry_arg,
                "/out:init.exe",
                "init.obj",
                "kernel32.lib",
                "synchronization.lib",
                "bcrypt.lib",
            ][..],
        ),
    ] {
        let out = msvc_command(tool)?
            .creation_flags(0x08000000)
            .current_dir(dir.path())
            .env_remove("LINK")
            .env_remove("_LINK_")
            .args(args)
            .output()?;
        ensure!(
            out.status.success(),
            "{tool} failed\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let run = Command::new(dir.path().join("init.exe"))
        .creation_flags(0x08000000)
        .current_dir(dir.path())
        .output()?;
    verify(dir.path(), &run)
}
