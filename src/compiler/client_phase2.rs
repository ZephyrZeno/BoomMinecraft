//! Services reached while System.initPhase2 creates the boot layer. The JDK
//! constructs the unnamed Module. MASM publishes that same reference in the
//! existing class-mirror root table.
use super::{
    batch_catalog::Catalog,
    batch_class_bootstrap::Method,
    batch_classes::{self, Module},
    batch_compile::{Symbols, write_unit},
    batch_frames, client_bootstrap, client_graph,
    client_metadata::{self, Group},
    client_process::{Field, java},
    original_replay::ReplaySession,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    path::Path,
};

pub(super) const GROUP: &str = "module-bootstrap";
const WINDOWS: &str = "java/io/WinNTFileSystem";
const FILE: &str = "java/io/File";
const BOOT: &str = "jdk/internal/loader/BootLoader";
const MODULE: &str = "java/lang/Module";
pub(super) const SUPPORT: [&str; 2] = [FILE, MODULE];
const FILE_POOL: &str = "boom_provider_winnt_file_pool";
const FILE_INIT: &str = "boom_provider_winnt_file_service";
const PUBLISH: &str = "boom_boot_unnamed_normal";
pub(super) const SPECS: [(&str, &str, &str, u16, u32); 2] = [
    (WINDOWS, "initIDs", "()V", 0x10a, 0),
    (
        BOOT,
        "setBootLoaderUnnamedModule0",
        "(Ljava/lang/Module;)V",
        0x10a,
        0,
    ),
];
const PATH: Field = Field {
    owner: FILE,
    name: "path",
    desc: "Ljava/lang/String;",
    access: 0x12,
};
const UNNAMED: Field = Field {
    owner: BOOT,
    name: "UNNAMED_MODULE",
    desc: "Ljava/lang/Module;",
    access: 0x1a,
};

pub(super) fn declarations(c: &Catalog) -> Result<Vec<Method>> {
    SPECS
        .into_iter()
        .map(|spec| {
            let flags = match spec.0 {
                WINDOWS => 0x30,
                BOOT => 0x21,
                _ => anyhow::bail!("Unknown phase 2 native"),
            };
            client_bootstrap::native_declaration(c, flags, spec)
        })
        .collect()
}

fn module_slot(modules: &[Module], slot: usize) -> Result<()> {
    ensure!(
        modules.iter().enumerate().all(|(i, m)| i == m.id)
            && modules
                .iter()
                .filter(|m| m.loader == 0 && m.name.is_none())
                .map(|m| m.id)
                .eq([slot]),
        "Ambiguous bootstrap unnamed module"
    );
    Ok(())
}

fn body(session: &ReplaySession<'_>, mirrors: &batch_classes::Summary) -> Result<String> {
    let c = session.catalog();
    let (file, index) = PATH.member(c)?;
    let offset = PATH.offset(session)?;
    let (boot, cell) = UNNAMED.member(c)?;
    let module = java(c, MODULE)?;
    let shape = &mirrors.source_shape;
    let slot = mirrors.bootstrap_unnamed_module_slot;
    let count = mirrors.modules.len();
    module_slot(&mirrors.modules, slot)?;
    ensure!(
        c.nodes[file].access == 0x21
            && c.nodes[module].access == 0x31
            && mirrors.abi == 1
            && shape.module_type == module
            && mirrors
                .loader_keys
                .first()
                .is_some_and(|v| v == "bootstrap")
            && mirrors.root_cells == mirrors.type_capacity + mirrors.loader_keys.len() + count,
        "Changed File or module root layout"
    );
    let mut text = format!(
        "EXTERN GetModuleHandleExW:PROC\nEXTERN GetProcAddress:PROC\nEXTERN __imp_CreateFileW:QWORD\n\
        .const\nALIGN 8\nrpr_file_path_field QWORD OFFSET boom_layout{file}\n DWORD {offset},{index},{file},8\n\
        rpr_final_path_name BYTE \"GetFinalPathNameByHandleW\",0\n.data\nALIGN 8\n\
        PUBLIC {FILE_POOL}\n{FILE_POOL} DWORD 053464E57h,1,0,0\n QWORD OFFSET boom_class{file},OFFSET rpr_file_path_field,0,0,0,0\n"
    );
    text.push_str(include_str!(
        "../../native/providers/winnt_filesystem.asm.inc"
    ));
    writeln!(text, "\nBUN_SLOT EQU {slot}\nBUN_MODULES EQU {count}")?;
    for (key, name, desc, access) in [
        ("LAYER", "layer", "Ljava/lang/ModuleLayer;", 0x12),
        ("NAME", "name", "Ljava/lang/String;", 0x12),
        ("LOADER", "loader", "Ljava/lang/ClassLoader;", 0x12),
        (
            "DESCRIPTOR",
            "descriptor",
            "Ljava/lang/module/ModuleDescriptor;",
            0x12,
        ),
        ("ENABLE", "enableNativeAccess", "Z", 2),
    ] {
        let at = Field {
            owner: MODULE,
            name,
            desc,
            access,
        }
        .offset(session)?;
        if key == "LOADER" {
            ensure!(
                at == shape.module_loader_offset,
                "Mismatched module loader field"
            );
        }
        writeln!(text, "BUN_{key} EQU {at}")?;
    }
    // Expand symbol operands before write_unit collects the COFF imports.
    for line in include_str!("../../native/providers/boot_unnamed_normal.asm.inc").lines() {
        if !line.starts_with("EXTERN boom_") {
            let line = line
                .replace("BUN_OWNER", &format!("boom_class{boot}"))
                .replace("BUN_STATIC", &format!("boom_s{boot}_{cell}"))
                .replace("BUN_LAYOUT", &format!("boom_layout{module}"));
            writeln!(text, "{line}")?;
        }
    }
    Ok(text)
}

pub(super) fn build(
    session: &ReplaySession<'_>,
    root: &Path,
    mirrors: &batch_classes::Summary,
    methods: &[Method],
) -> Result<Group> {
    let mut body = body(session, mirrors)?;
    let mut records = Vec::new();
    for m in methods {
        let (pool, service) = match m.name.as_str() {
            "initIDs" => (FILE_POOL, FILE_INIT),
            "setBootLoaderUnnamedModule0" => ("boom_java_class_pool", PUBLISH),
            _ => anyhow::bail!("Unexpected module bootstrap method"),
        };
        body.push_str(&batch_frames::native_adapter(
            m.method,
            m.class_id,
            pool,
            service,
            m.operation,
        ));
        serde_json::to_writer(&mut records, m)?;
        records.push(b'\n');
    }
    let dir = root.join(GROUP);
    fs::create_dir(&dir)?;
    let unit = write_unit(&Symbols::new()?, &dir.join("0000.asm"), 0, &body, false)?;
    let index = client_graph::archive_file(&dir.join("index.zip"), "methods.jsonl", &records)?;
    client_metadata::assemble(&dir, index, vec![unit])
}

pub(super) fn verify(
    link: &client_graph::LinkInputs,
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    owners: &BTreeMap<String, usize>,
    headers: &BTreeMap<&str, super::batch_catalog::Header>,
) -> Result<()> {
    let file = owners[FILE];
    let module = owners[MODULE];
    let boot = owners[BOOT];
    let boot_field = headers[BOOT]
        .fields
        .iter()
        .position(|f| {
            f.name == UNNAMED.name && f.descriptor == UNNAMED.desc && f.access == UNNAMED.access
        })
        .context("Missing BootLoader module root")?;
    for s in [FILE_POOL, FILE_INIT, PUBLISH] {
        ensure!(defs.contains(s), "Missing module bootstrap export {s}");
    }
    for name in [
        format!("boom_layout{module}"),
        format!("boom_layout{file}"),
        format!("boom_class{file}"),
        format!("boom_class{}", owners[WINDOWS]),
        format!("boom_class{boot}"),
        format!("boom_s{boot}_{boot_field}"),
        "boom_trace_pool".into(),
        "boom_java_class_pool".into(),
    ] {
        ensure!(
            refs.contains(&name) && link.defines(&name),
            "Missing module bootstrap dependency {name}"
        );
    }
    for name in [
        "GetModuleHandleExW",
        "GetProcAddress",
        "__imp_CreateFileW",
        "GetCurrentThreadId",
        "boom_class_ensure32",
        "boom_heap_contains",
        "boom_object_check",
        "boom_java_class_bind_module",
        "boom_trace_enter",
        "boom_trace_leave",
    ] {
        ensure!(
            refs.contains(name),
            "Missing module bootstrap import {name}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bootstrap_module_must_be_the_unique_unnamed_root_of_loader_zero() {
        let mut modules = [
            Module {
                id: 0,
                name: Some("java.base".into()),
                loader: 0,
            },
            Module {
                id: 1,
                name: None,
                loader: 1,
            },
            Module {
                id: 2,
                name: None,
                loader: 0,
            },
        ];
        assert!(module_slot(&modules, 2).is_ok());
        assert!(module_slot(&modules, 0).is_err());
        assert!(module_slot(&modules, 1).is_err());
        modules[1].loader = 0;
        assert!(module_slot(&modules, 2).is_err());
        modules[1].loader = 1;
        modules[2].id = 5;
        assert!(module_slot(&modules, 5).is_err());
    }
}
