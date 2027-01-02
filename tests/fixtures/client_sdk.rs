//! SDK probes are isolated test executables. Only the checked MASM offsets
//! are compiled into the client.
use anyhow::{Context, Result, ensure};
use boom_minecraft::tools::msvc_command;
use std::{collections::BTreeMap, os::windows::process::CommandExt, path::Path, process::Command};

pub fn probe(stems: &[&str]) -> Result<BTreeMap<String, u64>> {
    let dir = tempfile::tempdir()?;
    let mut sdk = BTreeMap::new();
    for stem in stems {
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/host")
            .join(format!("{stem}.c"));
        let probe = dir.path().join(format!("{stem}.exe"));
        let build = msvc_command("cl.exe")?
            .current_dir(dir.path())
            .creation_flags(0x08000000)
            .env_remove("CL")
            .env_remove("_CL_")
            .env_remove("LINK")
            .env_remove("_LINK_")
            .args(["/nologo", "/std:c17", "/TC", "/MT"])
            .arg(source)
            .output()?;
        ensure!(
            build.status.success(),
            "SDK probe {stem} failed\n{}{}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );
        let run = Command::new(probe)
            .current_dir(dir.path())
            .creation_flags(0x08000000)
            .output()?;
        ensure!(run.status.success(), "SDK probe {stem} did not complete");
        let mut result: BTreeMap<String, serde_json::Value> = serde_json::from_slice(&run.stdout)?;
        assert_eq!(result.remove("probe_complete"), Some(true.into()));
        for (key, val) in result {
            let size = val.as_u64().context("Non-numeric Windows SDK value")?;
            if let Some(prev) = sdk.insert(key.clone(), size) {
                assert_eq!(prev, size, "{key}");
            }
        }
    }
    assert_eq!(sdk["pointer_bytes"], 8);
    assert_eq!(sdk["wchar_bytes"], 2);
    Ok(sdk)
}

pub fn check_offsets(sdk: &BTreeMap<String, u64>, asm: &str, count: usize) -> Result<()> {
    let mut seen = BTreeMap::new();
    for line in asm.lines() {
        if line.starts_with(';') || line.is_empty() {
            continue;
        }
        let (decl, field) = line.split_once(" ; ").context("SDK key")?;
        let (name, value) = decl.split_once(" EQU ").context("SDK offset")?;
        let expected = if field == "NDIS_IF_MAX_STRING_SIZE+1" {
            sdk["NDIS_IF_MAX_STRING_SIZE"] + 1
        } else {
            sdk[field]
        };
        assert_eq!(value.parse::<u64>()?, expected, "{name}");
        assert!(seen.insert(name, field).is_none());
    }
    assert_eq!(seen.len(), count);
    Ok(())
}
