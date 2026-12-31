//! Exercise the published x64 entry with deliberately different layouts for
//! java.lang.reflect.Method and Constructor. No Java code runs in this test.
#![cfg(all(windows, target_arch = "x86_64"))]

use anyhow::{Result, ensure};
use boom_minecraft::tools::msvc_command;
use std::{fs, os::windows::process::CommandExt, process::Command};

#[test]
fn reflected_constructors_require_an_exact_declaration() -> Result<()> {
    let mut kernel = include_str!("../native/kernels/client_handles.asm.inc").to_owned();
    for (tag, value) in [
        ("CLASSES", 2),
        ("METHODS", 3),
        ("CAPACITY", 32),
        ("LOADER_COUNT", 3),
        ("PAGE_SHIFT", 4),
        ("PAGE_MASK", 15),
        ("CLASS_ARRAY", 13),
        ("STRING", 14),
        ("BYTE_ARRAY", 15),
        ("MEMBER", 11),
        ("TYPE", 18),
        ("CLASS", 0),
        ("TOKEN", 8),
        ("FLAGS", 16),
        ("NAME", 24),
        ("SIGNATURE", 32),
        ("RETURN", 0),
        ("PARAMS", 8),
        ("REFLECT_METHOD", 12),
        ("REFLECT_CLASS", 0),
        ("REFLECT_SLOT", 8),
        ("REFLECT_MODS", 12),
        ("REFLECT_NAME", 16),
        ("REFLECT_RETURN", 24),
        ("REFLECT_PARAMS", 32),
        ("REFLECT_CTOR", 19),
        ("CTOR_CLASS", 8),
        ("CTOR_SLOT", 0),
        ("CTOR_MODS", 4),
        ("CTOR_PARAMS", 16),
        ("CODER", 8),
        ("VALUE", 0),
        ("HANDLE", 6),
        ("VAR_HANDLE", 7),
        ("THROWABLE", 5),
        ("RESOLVED", 3),
        ("LONG", 4),
        ("OBJECT_ARRAY", 16),
        ("LONG_VALUE", 0),
        ("VOID", 31),
    ] {
        kernel = kernel.replace(&format!("@{tag}@"), &value.to_string());
    }
    let fixture = include_str!("fixtures/client_member_init.asm");
    let dir = tempfile::tempdir()?;
    fs::write(
        dir.path().join("init.asm"),
        format!("option casemap:none\n{kernel}\n{fixture}"),
    )?;
    for (tool, args) in [
        ("ml64.exe", &["/nologo", "/c", "init.asm"][..]),
        (
            "link.exe",
            &[
                "/nologo",
                "/nodefaultlib",
                "/machine:x64",
                "/subsystem:console",
                "/entry:verify_member_init",
                "/out:init.exe",
                "init.obj",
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
    assert_eq!(run.status.code(), Some(0), "failed member init case");
    Ok(())
}
