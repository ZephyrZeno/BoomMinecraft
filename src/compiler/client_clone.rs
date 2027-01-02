//! Bind the actual Object.clone native. This is also used by code whose
//! receiver is typed as Object but is an array at run time.
use super::{
    batch_catalog::{Catalog, Header},
    batch_class_bootstrap::Method,
    batch_compile::{Symbols, write_unit},
    batch_frames,
    client_bootstrap::native_declaration,
    client_graph::{self, LinkInputs},
    client_metadata::{AssemblyPass, Group},
    client_process::java,
    client_reflection::{Spec, member},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

pub(super) const GROUP: &str = "object-clone";
const OBJECT: &str = "java/lang/Object";
const CLONEABLE: &str = "java/lang/Cloneable";
const ERROR: &str = "java/lang/CloneNotSupportedException";
const THROWABLE: &str = "java/lang/Throwable";
const CLASS: &str = "java/lang/Class";
const INIT: &str = "(Ljava/lang/String;)V";
const GET_NAME: &str = "()Ljava/lang/String;";
pub(super) const SUPPORT: [&str; 3] = [CLONEABLE, ERROR, THROWABLE];
pub(super) const SPEC: Spec = (OBJECT, "clone", "()Ljava/lang/Object;", 0x104, 0);
const POOL: &str = "boom_object_clone_pool";
const SERVICE: &str = "boom_object_clone_service";

pub(super) fn declaration(c: &Catalog) -> Result<Method> {
    native_declaration(c, 0x21, SPEC)
}

pub(super) fn build(c: &Catalog, assembly: &mut AssemblyPass<'_>) -> Result<Group> {
    let root = assembly.root;
    let m = declaration(c)?;
    let cloneable = java(c, CLONEABLE)?;
    let throwable = java(c, THROWABLE)?;
    let (error, init) = member(c, ERROR, "<init>", INIT, 1)?;
    let (_, get_name) = member(c, CLASS, "getName", GET_NAME, 1)?;
    let mut body=format!(".const\nALIGN 8\nPUBLIC {POOL}\n{POOL} DWORD 04E4C434Fh,1,96,0
 QWORD OFFSET boom_heap_ptr,OFFSET boom_runtime_type_map,OFFSET boom_t{cloneable},OFFSET boom_java_class_pool
 QWORD OFFSET boom_class{error},OFFSET boom_layout{error},OFFSET boom_m{init},OFFSET boom_m{get_name}
 QWORD OFFSET boom_t{throwable},0\n");
    body.push_str(
        &include_str!("../../native/providers/object_clone.asm.inc")
            .replace("PUBLIC boom_object_clone_service", ""),
    );
    body.push('\n');
    body.push_str(&batch_frames::client_native_adapter(
        m.method,
        m.class_id,
        POOL,
        SERVICE,
        m.operation,
    ));
    let dir = root.join(GROUP);
    fs::create_dir(&dir)?;
    let unit = write_unit(&Symbols::new()?, &dir.join("0000.asm"), 0, &body, false)?;
    let mut data = serde_json::to_vec(&m)?;
    data.push(b'\n');
    let index = client_graph::archive_file(&dir.join("index.zip"), "methods.jsonl", &data)?;
    assembly.assemble(&dir, index, vec![unit])
}

pub(super) fn verify(
    link: &LinkInputs,
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    owners: &BTreeMap<&str, Header>,
) -> Result<()> {
    let find = |owner: &str, name: &str, desc: &str, access: u16| -> Result<usize> {
        let mut rows = owners[owner]
            .methods
            .iter()
            .filter(|m| m.name == name && m.descriptor == desc);
        let m = rows.next().context("Missing clone callback")?;
        ensure!(
            rows.next().is_none()
                && m.access == access
                && m.code_sha256.is_some() == (access & 0x100 == 0),
            "Different clone method"
        );
        Ok(m.id)
    };
    let id = find(OBJECT, SPEC.1, SPEC.2, SPEC.3)?;
    let error = owners[ERROR].class_id;
    let mut imports = BTreeSet::from([
        format!("boom_class{}", owners[OBJECT].class_id),
        format!("boom_trace_method{id}"),
        format!("boom_t{}", owners[CLONEABLE].class_id),
        format!("boom_t{}", owners[THROWABLE].class_id),
        format!("boom_class{error}"),
        format!("boom_layout{error}"),
        "boom_java_class_pool".into(),
        "boom_runtime_type_map".into(),
        "boom_trace_pool".into(),
        "boom_java_check_deep_stack".into(),
        "boom_heap_ptr".into(),
    ]);
    for method in [
        find(ERROR, "<init>", INIT, 1)?,
        find(CLASS, "getName", GET_NAME, 1)?,
    ] {
        ensure!(
            link.defines(&format!("boom_m{method}_body")),
            "Missing Java clone callback"
        );
        imports.insert(format!("boom_m{method}"));
    }
    ensure!(
        imports.iter().all(|n| link.defines(n)),
        "Unknown clone metadata"
    );
    imports.extend(
        [
            "boom_heap_contains",
            "boom_runtime_row",
            "boom_type_assignable",
            "boom_heap_alloc",
            "boom_java_class_load",
            "boom_class_ensure32",
            "boom_object_new",
            "boom_exception_set32",
            "boom_trace_enter",
            "boom_trace_leave",
        ]
        .map(str::to_owned),
    );
    ensure!(
        *refs == imports
            && *defs
                == BTreeSet::from([
                    POOL.into(),
                    SERVICE.into(),
                    format!("boom_m{id}"),
                    format!("boom_m{id}_native")
                ]),
        "Different clone service dependencies"
    );
    Ok(())
}
