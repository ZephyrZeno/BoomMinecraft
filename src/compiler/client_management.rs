//! Bootstrap management natives for the assembly VM. Both library callbacks
//! share the VM epoch and interface, but keep independent pins and state.
use super::{
    batch_catalog::Header,
    client_jimage::{append, section},
    client_process::Spec,
    original_replay::ReplaySession,
};
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeSet, fmt::Write as _};

pub(super) const OWNER: &str = "sun/management/VMManagementImpl";
pub(super) const SOURCE: &str = "jdk:java.management";
pub(super) const SERVICE: (&str, &str) = ("boom_management_interface", "boom_management_service");
pub(super) const SPECS: [Spec; 10] = [
    (OWNER, "getVersion0", "()Ljava/lang/String;", 0x10a, 0),
    (OWNER, "initOptionalSupportFields", "()V", 0x10a, 1),
    (OWNER, "getProcessId", "()I", 0x102, 2),
    (OWNER, "getVmArguments0", "()[Ljava/lang/String;", 0x101, 3),
    (OWNER, "getStartupTime", "()J", 0x101, 4),
    (OWNER, "getUptime0", "()J", 0x102, 5),
    (OWNER, "getAvailableProcessors", "()I", 0x101, 6),
    (
        OWNER,
        "isThreadContentionMonitoringEnabled",
        "()Z",
        0x101,
        7,
    ),
    (OWNER, "isThreadCpuTimeEnabled", "()Z", 0x101, 8),
    (OWNER, "isThreadAllocatedMemoryEnabled", "()Z", 0x101, 9),
];

// The bit positions belong to the provider, the physical cells to the JDK.
const OPTIONAL: [&str; 8] = [
    "compTimeMonitoringSupport",
    "threadContentionMonitoringSupport",
    "currentThreadCpuTimeSupport",
    "otherThreadCpuTimeSupport",
    "objectMonitorUsageSupport",
    "synchronizerUsageSupport",
    "threadAllocatedMemorySupport",
    "remoteDiagnosticCommandsSupport",
];

fn cells<'a>(
    id: usize,
    fields: impl Iterator<Item = (&'a str, &'a str, u16)>,
) -> Result<Vec<String>> {
    let mut indices = [None; OPTIONAL.len()];
    for (index, (name, descriptor, access)) in fields.enumerate() {
        if let Some(bit) = OPTIONAL.iter().position(|&expected| name == expected) {
            ensure!(
                descriptor == "Z" && access == 0xa && indices[bit].replace(index).is_none(),
                "Invalid management capability field {name}"
            );
        }
    }
    indices
        .iter()
        .enumerate()
        .map(|(bit, index)| {
            let index = index
                .with_context(|| format!("Missing management capability {}", OPTIONAL[bit]))?;
            Ok(format!("boom_s{id}_{index}"))
        })
        .collect()
}

fn kernel(owner: usize, cells: &[String]) -> Result<String> {
    let src = include_str!("../../native/providers/management.asm.inc");
    let mut writes = String::new();
    ensure!(
        cells.len() == OPTIONAL.len()
            && src.matches(" ; MGMT_OPTIONAL_STORES").count() == 1
            && src.matches("MGMT_LAYOUT").count() == 1,
        "Changed management provider"
    );
    for cell in cells {
        writeln!(
            writes,
            " mov edx,eax\n and edx,1\n mov BYTE PTR [{cell}],dl\n shr eax,1"
        )?;
    }
    let mut body = String::from("PUBLIC boom_management_interface\nPUBLIC boom_management_epoch\n");
    append(
        &mut body,
        &src.replace(" ; MGMT_OPTIONAL_STORES", &writes)
            .replace("MGMT_LAYOUT", &format!("boom_layout{owner}")),
    );
    // Specialize the shared registration callback for the second descriptor.
    let callback = section(
        src,
        "boom_management_on_load PROC FRAME",
        "boom_management_on_load ENDP",
    )?;
    ensure!(
        callback.matches("boom_management_library_module").count() == 1,
        "Changed management descriptor check"
    );
    append(
        &mut body,
        &callback
            .replace(
                "boom_management_library_module",
                "boom_management_ext_library_module",
            )
            .replace("boom_management_on_load", "boom_management_ext_on_load")
            .replace("mgl_", "mxl_"),
    );
    Ok(body)
}

pub(super) fn emit(s: &ReplaySession<'_>, id: usize) -> Result<String> {
    let node = &s.catalog().nodes[id];
    ensure!(
        node.key.name == OWNER
            && node.origin.source_id == SOURCE
            && node.origin.loader == "bootstrap"
            && node.origin.generated.is_none()
            && node.access == 0x20
            && s.layouts()[id].candidate.is_some(),
        "Invalid management class layout"
    );
    let names = cells(
        id,
        node.fields
            .iter()
            .map(|f| (f.name.as_str(), f.descriptor.as_str(), f.access)),
    )?;
    kernel(id, &names)
}

pub(super) fn verify(defs: &BTreeSet<String>, refs: &BTreeSet<String>, h: &Header) -> Result<()> {
    ensure!(
        h.name == OWNER
            && h.access == 0x20
            && h.origin.source_id == SOURCE
            && h.origin.loader == "bootstrap"
            && h.origin.generated.is_none(),
        "Wrong management provider origin"
    );
    for sym in [
        SERVICE.0,
        SERVICE.1,
        "boom_management_start",
        "boom_management_epoch",
        "boom_management_on_load",
        "boom_management_ext_on_load",
        "boom_management_library_module",
        "boom_management_ext_library_module",
    ] {
        ensure!(defs.contains(sym), "Missing management symbol {sym}");
    }
    let id = h.class_id;
    let slots = cells(
        id,
        h.fields
            .iter()
            .map(|f| (f.name.as_str(), f.descriptor.as_str(), f.access)),
    )?;
    let prefix = format!("boom_s{id}_");
    let linked: BTreeSet<_> = refs
        .iter()
        .filter(|name| name.starts_with(&prefix))
        .collect();
    ensure!(
        linked == slots.iter().collect() && refs.contains(&format!("boom_layout{id}")),
        "Changed management field bindings"
    );
    for sym in [
        "boom_processor_count",
        "GetCurrentProcessId",
        "boom_vm_nano_time",
        "boom_vm_current_time_millis",
    ] {
        ensure!(refs.contains(sym), "Missing management dependency {sym}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_bits_follow_field_names_and_preserve_unrelated_fields() -> Result<()> {
        let mut fields = OPTIONAL
            .into_iter()
            .rev()
            .map(|n| (n, "Z", 10))
            .collect::<Vec<_>>();
        fields.insert(1, ("gcNotificationSupport", "Z", 10));
        let names = cells(19, fields.iter().copied())?;
        assert_eq!(names[0], "boom_s19_8");
        assert_eq!(names[7], "boom_s19_0");
        let asm = kernel(19, &names)?;
        assert_eq!(asm.matches("mov BYTE PTR [boom_s19_").count(), 8);
        assert!(!asm.contains("boom_s19_1]"));
        assert!(asm.contains("lea rdx,boom_layout19"));
        for lib in ["management", "management_ext"] {
            let name = format!("boom_{lib}_on_load");
            let cb = section(&asm, &format!("{name} PROC FRAME"), &format!("{name} ENDP"))?;
            assert!(cb.contains(&format!("lea rax,boom_{lib}_library_module")));
            assert!(cb.contains("call boom_builtin_module_check"));
            assert!(cb.contains("cmp DWORD PTR [boom_management_epoch],2"));
        }
        Ok(())
    }

    #[test]
    fn reject_changed_or_ambiguous_management_cells() {
        let fields = OPTIONAL.map(|n| (n, "Z", 10));
        assert!(cells(5, fields.into_iter().skip(1)).is_err());
        assert!(cells(5, fields.into_iter().chain([fields[0]])).is_err());
        for row in [(OPTIONAL[0], "I", 10), (OPTIONAL[0], "Z", 2)] {
            let mut invalid = fields;
            invalid[0] = row;
            assert!(cells(5, invalid.into_iter()).is_err());
        }
    }
}
