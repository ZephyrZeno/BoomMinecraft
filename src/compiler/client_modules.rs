//! Bind the JDK's Module natives to this client's existing Class mirror roots.
//! Only immutable name/loader/package data is compiled here. The MASM service
//! publishes the actual Module objects and mutates read and export edges.
use super::{
    batch_catalog::Header,
    batch_classes::{CLIENT_MODULE_CAPACITY, Module, Summary},
    client_graph::LinkInputs,
    client_loader,
    client_phase2::MODULE,
    client_process::{CALLBACKS, Field, java},
    original_replay::ReplaySession,
};
use crate::{boot_modules::Snapshot, jdk_classes::loader_name};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

pub(super) const DEFINITIONS: (&str, &str) = (
    "boom_provider_module_definitions_pool",
    "boom_provider_module_definitions_service",
);
pub(super) const LOADERS: &str = "jdk/internal/loader/ClassLoaders";
pub(super) const ERRORS: [&str; 4] = [
    "java/lang/NullPointerException",
    "java/lang/IllegalArgumentException",
    "java/lang/IllegalStateException",
    "java/lang/InternalError",
];
pub(super) const UNNAMED: Field = Field {
    owner: client_loader::LOADER,
    name: "unnamedModule",
    desc: "Ljava/lang/Module;",
    access: 0x12,
};
const STATICS: [Field; 2] = [
    Field {
        owner: LOADERS,
        name: "PLATFORM_LOADER",
        desc: "Ljdk/internal/loader/ClassLoaders$PlatformClassLoader;",
        access: 0x1a,
    },
    Field {
        owner: LOADERS,
        name: "APP_LOADER",
        desc: "Ljdk/internal/loader/ClassLoaders$AppClassLoader;",
        access: 0x1a,
    },
];
const LOCKS: [&str; 4] = [
    "AcquireSRWLockExclusive",
    "ReleaseSRWLockExclusive",
    "AcquireSRWLockShared",
    "ReleaseSRWLockShared",
];
// The error index is part of the module_definitions_normal MASM ABI.
const MESSAGES: [(usize, &str); 15] = [
    (0, "Null module object"),
    (1, "module is not an instance of type java.lang.Module"),
    (0, "Null module name"),
    (1, "Invalid module name: "),
    (1, "Class loader must be the boot class loader"),
    (1, "Bad package name"),
    (3, "Module java.base is already defined"),
    (0, "from_module is null"),
    (1, "from_module is not valid"),
    (1, "from_module cannot be found"),
    (0, "to_module is null"),
    (1, "to_module is invalid"),
    (0, "package is null"),
    (1, "module is invalid"),
    (0, "module is null"),
];

fn words(out: &mut String, label: &str, value: &str) -> Result<()> {
    writeln!(out, "{label} LABEL WORD")?;
    for line in value.encode_utf16().collect::<Vec<_>>().chunks(16) {
        writeln!(
            out,
            " WORD {}",
            line.iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(",")
        )?;
    }
    Ok(())
}

fn application_slot(modules: &[Module]) -> Result<usize> {
    ensure!(
        (1..=CLIENT_MODULE_CAPACITY).contains(&modules.len())
            && modules[0].name.as_deref() == Some("java.base")
            && modules[0].loader == 0,
        "Invalid JMOD module table"
    );
    let mut app = None;
    for (index, m) in modules.iter().enumerate() {
        ensure!(m.id == index && m.loader < 3, "Invalid JMOD loader or slot");
        if m.loader == 2 && m.name.is_none() {
            ensure!(
                app.replace(index).is_none(),
                "Duplicate unnamed application module"
            );
        }
    }
    app.context("Missing unnamed application module")
}

fn catalog(out: &mut String, modules: &[Module], snapshot: &Snapshot) -> Result<usize> {
    let mut packages = Vec::new();
    let mut seen = BTreeSet::new();
    let mut owners = BTreeSet::new();
    out.push_str(".const\nALIGN 8\njmod_module_keys LABEL BYTE\n");
    for m in modules {
        let start = packages.len();
        if let Some(name) = &m.name {
            let resolved = snapshot
                .graph
                .resolved
                .get(name)
                .context("Missing resolved module")?;
            let input = snapshot
                .modules
                .get(name)
                .context("Missing module descriptor")?;
            ensure!(
                seen.insert(name)
                    && input.descriptor.name == *name
                    && loader_name(resolved.loader)
                        == ["bootstrap", "platform", "vanilla-application"][m.loader],
                "JDK module identity differs: {name}"
            );
            let mut names: Vec<_> = input.descriptor.packages.iter().collect();
            names.sort_unstable();
            for package in names {
                ensure!(
                    !package.is_empty() && owners.insert(package),
                    "Duplicate or empty module package {package}"
                );
                packages.push((m.id, package));
            }
            writeln!(
                out,
                " QWORD OFFSET jmod_name{}\n DWORD {},{},{},{},1,0",
                m.id,
                name.encode_utf16().count(),
                m.loader,
                start,
                packages.len() - start
            )?;
        } else {
            writeln!(out, " QWORD 0\n DWORD 0,{},{start},0,0,0", m.loader)?;
        }
    }
    ensure!(
        seen.len() == snapshot.graph.resolved.len() && (1..=8192).contains(&packages.len()),
        "Incomplete module table or unsupported JMOD package count"
    );
    out.push_str("ALIGN 8\njmod_package_keys LABEL BYTE\n");
    for (i, (module, name)) in packages.iter().enumerate() {
        writeln!(
            out,
            " QWORD OFFSET jmod_package{i}\n DWORD {},{module}",
            name.encode_utf16().count()
        )?;
    }
    for m in modules {
        if let Some(name) = &m.name {
            words(out, &format!("jmod_name{}", m.id), name)?;
        }
    }
    for (i, (_, name)) in packages.iter().enumerate() {
        words(out, &format!("jmod_package{i}"), name)?;
    }
    Ok(packages.len())
}

fn exceptions(
    out: &mut String,
    s: &ReplaySession<'_>,
    modules: &[Module],
    ids: &[usize; CALLBACKS.len()],
) -> Result<()> {
    out.push_str("ALIGN 8\njmod_error_types LABEL QWORD\n");
    for (i, name) in ERRORS.iter().enumerate() {
        let class = java(s.catalog(), name)?;
        let ctor = ids[20 + i];
        ensure!(
            CALLBACKS[20 + i] == (*name, "<init>", "(Ljava/lang/String;)V", 1),
            "Wrong Module error constructor"
        );
        writeln!(
            out,
            " QWORD OFFSET boom_class{class},OFFSET boom_layout{class},OFFSET boom_m{ctor}"
        )?;
    }
    let messages: Vec<_> = MESSAGES
        .iter()
        .map(|(kind, text)| (*kind, text.to_string()))
        .chain(modules.iter().map(|m| {
            (
                2,
                format!(
                    "Module {} is already defined",
                    m.name.as_deref().unwrap_or("None")
                ),
            )
        }))
        .collect();
    out.push_str("ALIGN 8\njmod_error_messages LABEL BYTE\n");
    for (i, (kind, text)) in messages.iter().enumerate() {
        writeln!(
            out,
            " QWORD OFFSET jmod_error_text{i}\n DWORD {},{kind}",
            text.encode_utf16().count()
        )?;
    }
    for (i, (_, text)) in messages.iter().enumerate() {
        words(out, &format!("jmod_error_text{i}"), text)?;
    }
    Ok(())
}

// One global package index space backs the read/export graph. Only the
// immutable prefix is included in the loader's static lookup tables.
fn package_capacity(modules: usize, packages: usize) -> Result<usize> {
    ensure!(
        (1..CLIENT_MODULE_CAPACITY).contains(&modules) && (1..=8192).contains(&packages),
        "Invalid static module or package prefix"
    );
    Ok(packages + (CLIENT_MODULE_CAPACITY - modules) * 64)
}

pub(super) fn emit(
    s: &ReplaySession<'_>,
    mirrors: &Summary,
    snapshot: &Snapshot,
    ids: &[usize; CALLBACKS.len()],
) -> Result<String> {
    let c = s.catalog();
    let shape = &mirrors.source_shape;
    let app = application_slot(&mirrors.modules)?;
    ensure!(
        mirrors.loader_keys == ["bootstrap", "platform", "vanilla-application"]
            && shape.loader_type == java(c, client_loader::LOADER)?,
        "Unsupported JMOD loader domain"
    );
    let count = mirrors.modules.len();
    let loads = java(c, LOADERS)?;
    let (_, platform) = STATICS[0].member(c)?;
    let (_, application) = STATICS[1].member(c)?;
    let mut out = String::new();
    for api in LOCKS {
        writeln!(out, "EXTERN {api}:PROC")?;
    }
    let n = catalog(&mut out, &mirrors.modules, snapshot)?;
    let package_slots = package_capacity(count, n)?;
    exceptions(&mut out, s, &mirrors.modules, ids)?;
    let (pool, _) = DEFINITIONS;
    writeln!(out,"ALIGN 8
jmod_string_pool DWORD 050524F50h,2,0,0
 QWORD OFFSET boom_heap_ptr,OFFSET boom_java_properties_string_pool,0,0,0
 DWORD 0,0
 QWORD 0,0
 QWORD 0,OFFSET boom_java_property_copy,0,OFFSET boom_java_string_literal
.data?
ALIGN 8
PUBLIC boom_module_definitions_rows
boom_module_definitions_rows BYTE {CLIENT_MODULE_CAPACITY}*64 DUP(?)
PUBLIC boom_module_definitions_package_states
boom_module_definitions_package_states BYTE {package_slots}*32 DUP(?)
jmod_symbol_copies BYTE {count}*16384 DUP(?)
.data
ALIGN 8
PUBLIC boom_module_definitions_owned_buffers
boom_module_definitions_owned_buffers QWORD 0
ALIGN 8
PUBLIC {pool}
{pool} DWORD 0444F4D4Ah,1
 QWORD 0
 QWORD OFFSET boom_java_class_pool,OFFSET boom_module_definitions_rows,OFFSET jmod_module_keys
 QWORD OFFSET jmod_package_keys
 DWORD {n},{count}
 QWORD OFFSET boom_heap_ptr,OFFSET jmod_string_pool,OFFSET boom_runtime_type_map,OFFSET JMD_THROWABLE_TYPE
 QWORD OFFSET boom_s{loads}_{platform},OFFSET boom_s{loads}_{application},OFFSET boom_class{loads}")?;
    out.push_str("BOOM_DYNAMIC_MODULES EQU 1\n");
    for kernel in [
        include_str!("../../native/providers/module_definitions_normal.asm.inc"),
        include_str!("../../native/providers/dynamic_modules.asm.inc"),
    ] {
        writeln!(out, "{kernel}")?;
    }
    out.push('\n');
    let field = |owner, name, desc| {
        Field {
            owner,
            name,
            desc,
            access: 0x12,
        }
        .offset(s)
    };
    for (key, value) in [
        (
            "JMD_MODULE_LAYOUT",
            format!("boom_layout{}", shape.module_type),
        ),
        (
            "JMD_MODULE_NAME",
            field(MODULE, "name", "Ljava/lang/String;")?.to_string(),
        ),
        ("JMD_MODULE_LOADER", shape.module_loader_offset.to_string()),
        (
            "JMD_STRING_LAYOUT",
            format!("boom_layout{}", java(c, "java/lang/String")?),
        ),
        (
            "JMD_STRING_VALUE",
            field("java/lang/String", "value", "[B")?.to_string(),
        ),
        (
            "JMD_STRING_CODER",
            field("java/lang/String", "coder", "B")?.to_string(),
        ),
        ("JMD_COUNT", count.to_string()),
        ("JMD_PACKAGE_COUNT", n.to_string()),
        ("JMD_APP_UNNAMED", app.to_string()),
        (
            "JMD_UNNAMED_FIELD",
            format!("boom_field_map{}", UNNAMED.map_id(s)?),
        ),
        (
            "JMD_THROWABLE_TYPE",
            format!("boom_t{}", java(c, "java/lang/Throwable")?),
        ),
    ] {
        out = out.replace(key, &value);
    }
    ensure!(!out.contains("JMD_"), "Unbound Module operand");
    Ok(out)
}

pub(super) fn verify(
    link: &LinkInputs,
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    owners: &BTreeMap<String, usize>,
    headers: &BTreeMap<&str, Header>,
    ids: &[usize; CALLBACKS.len()],
) -> Result<()> {
    for name in [
        "boom_dynamic_module_records",
        "boom_dynamic_modules_define",
        "boom_module_definitions_rows",
        "boom_module_definitions_package_states",
        "boom_module_definitions_owned_buffers",
        "boom_module_definitions_can_read",
        "boom_module_definitions_is_exported",
    ] {
        ensure!(defs.contains(name), "Missing module graph symbol {name}");
    }
    for name in LOCKS.into_iter().chain([
        "boom_java_class_bind_loader",
        "boom_java_class_bind_module",
        "boom_java_class_seal",
        "boom_runtime_row",
    ]) {
        ensure!(refs.contains(name), "Missing module service {name}");
    }
    let mut required = Vec::new();
    for f in STATICS {
        let index = headers[LOADERS]
            .fields
            .iter()
            .position(|m| m.name == f.name && m.descriptor == f.desc && m.access == f.access)
            .context("Missing ClassLoaders publication")?;
        required.push(format!("boom_s{}_{index}", owners[LOADERS]));
    }
    for (i, name) in ERRORS.iter().enumerate() {
        required.extend([
            format!("boom_layout{}", owners[*name]),
            format!("boom_class{}", owners[*name]),
            format!("boom_m{}", ids[20 + i]),
        ]);
    }
    for name in required {
        ensure!(
            refs.contains(&name) && link.defines(&name),
            "Missing module callback or static {name}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dynamic_packages_follow_the_static_keys_and_fit_all_remaining_slots() {
        assert_eq!(package_capacity(65, 772).unwrap(), 4804);
        assert_eq!(package_capacity(127, 8192).unwrap(), 8256);
        for (modules, packages) in [(0, 1), (128, 1), (1, 0), (1, 8193)] {
            assert!(package_capacity(modules, packages).is_err());
        }
    }

    #[test]
    fn module_graph_accepts_high_read_bits_and_rejects_overflow() {
        let mut entries: Vec<_> = (0..128)
            .map(|id| Module {
                id,
                loader: 0,
                name: Some(format!("m{id}")),
            })
            .collect();
        entries[0].name = Some("java.base".into());
        assert!(application_slot(&entries).is_err());
        entries[64] = Module {
            id: 64,
            loader: 2,
            name: None,
        };
        assert_eq!(application_slot(&entries).unwrap(), 64);
        entries[127] = Module {
            id: 127,
            loader: 2,
            name: None,
        };
        assert!(application_slot(&entries).is_err());
        entries[127].loader = 0;
        entries.push(Module {
            id: 128,
            loader: 1,
            name: Some("overflow".into()),
        });
        assert!(application_slot(&entries).is_err());
    }
}
