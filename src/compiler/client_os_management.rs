//! Bootstrap natives for the Windows implementation of OperatingSystemMXBean.
use super::{
    batch_catalog::Header, client_jimage::append, client_process::Spec,
    original_replay::ReplaySession,
};
use anyhow::{Result, ensure};
use std::{collections::BTreeSet, fmt::Write as _};

pub(super) const OWNER: &str = "com/sun/management/internal/OperatingSystemImpl";
pub(super) const SOURCE: &str = "jdk:jdk.management";
pub(super) const SERVICE: (&str, &str) = ("boom_management_os_pool", "boom_management_os_service");
pub(super) const SPECS: [Spec; 9] = [
    (OWNER, "initialize0", "()V", 0x10a, 0),
    (OWNER, "getCommittedVirtualMemorySize0", "()J", 0x102, 1),
    (OWNER, "getTotalMemorySize0", "()J", 0x102, 2),
    (OWNER, "getFreeMemorySize0", "()J", 0x102, 3),
    (OWNER, "getTotalSwapSpaceSize0", "()J", 0x102, 4),
    (OWNER, "getFreeSwapSpaceSize0", "()J", 0x102, 5),
    (OWNER, "getProcessCpuTime0", "()J", 0x102, 6),
    (OWNER, "getCpuLoad0", "()D", 0x102, 7),
    (OWNER, "getProcessCpuLoad0", "()D", 0x102, 8),
];
pub(super) const IMPORTS: &[&str] = &[
    "GetCurrentProcess",
    "GetProcessTimes",
    "GlobalMemoryStatusEx",
    "K32GetProcessMemoryInfo",
    "GetActiveProcessorCount",
    "GetActiveProcessorGroupCount",
    "GetSystemTimes",
];
const KERNEL: &str = include_str!("../../native/providers/management_os.asm.inc");

pub(super) fn emit(s: &ReplaySession<'_>, id: usize) -> Result<String> {
    let node = &s.catalog().nodes[id];
    ensure!(
        node.key.name == OWNER
            && node.origin.loader == "bootstrap"
            && node.origin.source_id == SOURCE
            && node.origin.generated.is_none()
            && node.access == 0x20
            && s.layouts()[id].candidate.is_some(),
        "Invalid Windows management class layout"
    );
    let mut text = String::new();
    for api in IMPORTS {
        writeln!(text, "EXTERN {api}:PROC")?;
    }
    ensure!(
        KERNEL.matches("MOS_LAYOUT").count() == 1,
        "Invalid operating system receiver check"
    );
    append(
        &mut text,
        &KERNEL.replace("MOS_LAYOUT", &format!("boom_layout{id}")),
    );
    Ok(text)
}

pub(super) fn verify(defs: &BTreeSet<String>, refs: &BTreeSet<String>, h: &Header) -> Result<()> {
    ensure!(
        h.name == OWNER
            && h.origin.loader == "bootstrap"
            && h.origin.source_id == SOURCE
            && h.origin.generated.is_none()
            && h.access == 0x20,
        "Wrong Windows management provider origin"
    );
    for name in [
        SERVICE.0,
        SERVICE.1,
        "boom_management_epoch",
        "boom_management_ext_library_module",
    ] {
        ensure!(
            defs.contains(name),
            "Missing Windows management export {name}"
        );
    }
    ensure!(
        refs.contains(&format!("boom_layout{}", h.class_id)),
        "Missing operating system receiver layout"
    );
    for api in IMPORTS.iter().copied().chain([
        "GetTickCount64",
        "AcquireSRWLockExclusive",
        "ReleaseSRWLockExclusive",
    ]) {
        ensure!(
            refs.contains(api),
            "Missing Windows management import {api}"
        );
    }
    Ok(())
}
