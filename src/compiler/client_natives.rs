//! Link inputs for original bootstrap natives. The implementations live in the
//! assembly runtime. Thread registration uses its real import address table.
use super::{
    batch_catalog::{Catalog, Header},
    batch_compile::Symbols,
    batch_system,
    original_replay::ReplaySession,
    thread_natives::{self, Operation},
    translation_ir::Store,
};
use crate::{
    assembly_cache,
    bytecode::ClassArchives,
    files::{self, FileDigest},
    jdk,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    fs,
    path::Path,
};

type Names = BTreeSet<String>;
const SYSTEM: &str = "java/lang/System";
const THREAD: &str = "java/lang/Thread";
const BASE: &str = "java/lang/BaseVirtualThread";
const MASK: u32 = 0x28034;
const ORDER: [Operation; 6] = [
    Operation::Register,
    Operation::Carrier,
    Operation::Current,
    Operation::Materialize,
    Operation::Yield,
    Operation::IdAddress,
];

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Family {
    class_id: usize,
    class_sha256: String,
    methods: Vec<usize>,
    assembly: FileDigest,
    object: FileDigest,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Providers {
    key: String,
    system: Family,
    thread: Family,
    virtual_base: usize,
    linked: bool,
    executed: bool,
}

fn thread_spec(op: Operation) -> (&'static str, &'static str, u16) {
    if op == Operation::Register {
        ("registerNatives", "()V", 0x10a)
    } else {
        thread_natives::MEMBERS[op.index() as usize]
    }
}

fn thread_members(node: &super::batch_catalog::Node) -> Result<Vec<usize>> {
    ensure!(
        node.key.name == THREAD
            && node.access == 0x21
            && node.origin.loader == "bootstrap"
            && node.origin.source_id == "jdk:java.base"
            && node.origin.generated.is_none(),
        "Thread needs its original bootstrap definition"
    );
    let expected: BTreeSet<_> = thread_natives::MEMBERS
        .into_iter()
        .chain([
            thread_spec(Operation::Register),
            ("clearInterruptEvent", "()V", 0x10a),
        ])
        .collect();
    let native: Vec<_> = node
        .methods
        .iter()
        .zip(&node.method_ids)
        .filter(|(m, _)| m.access & 0x100 != 0)
        .collect();
    let actual: BTreeMap<_, _> = native
        .iter()
        .map(|(m, id)| ((m.name.as_str(), m.descriptor.as_str(), m.access), **id))
        .collect();
    ensure!(
        native.len() == 20 && expected.iter().copied().eq(actual.keys().copied()),
        "Changed Thread native inventory"
    );
    Ok(ORDER.map(|op| actual[&thread_spec(op)]).to_vec())
}

// Same pool ABI and slot order as native/providers/normal_thread.asm.inc.
// Resolve function pointers from the DLL's IAT, never from local jump thunks.
fn thread_source(thread: usize, base: usize, methods: &[usize]) -> Result<String> {
    ensure!(
        methods.len() == ORDER.len()
            && methods.iter().collect::<BTreeSet<_>>().len() == ORDER.len(),
        "Incomplete Thread provider"
    );
    let mut text = format!(
        "option casemap:none\nEXTERN boom_class_ensure32:PROC\nEXTERN boom_class{thread}:BYTE\n"
    );
    let mut imports = Names::from([
        format!("boom_layout{thread}"),
        format!("boom_t{thread}"),
        format!("boom_t{base}"),
        "boom_runtime_type_map".into(),
        "boom_heap_ptr".into(),
        "boom_thread_native_bind".into(),
        "boom_thread_native_register".into(),
        "boom_thread_native_dispatch".into(),
    ]);
    imports.extend((0..18).map(|i| format!("__imp_boom_thread_native_{i}")));
    for name in imports {
        let ty = if name.starts_with("__imp_") {
            "QWORD"
        } else if name.starts_with("boom_thread_native_") {
            "PROC"
        } else {
            "BYTE"
        };
        writeln!(text, "EXTERN {name}:{ty}")?;
    }
    text.push_str(".const\n");
    for (slot, (name, desc, _)) in thread_natives::MEMBERS.iter().enumerate() {
        for (part, value) in [("name", name), ("descriptor", desc)] {
            writeln!(text, "provider_thread_{part}{slot} LABEL BYTE")?;
            let bytes: Vec<_> = value.bytes().chain([0]).collect();
            for chunk in bytes.chunks(16) {
                writeln!(
                    text,
                    " BYTE {}",
                    chunk
                        .iter()
                        .map(u8::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                )?;
            }
        }
    }
    text.push_str("ALIGN 8\nprovider_thread_import_cells LABEL QWORD\n");
    for i in 0..18 {
        writeln!(text, " QWORD OFFSET __imp_boom_thread_native_{i}")?;
    }
    text.push_str(".data\nALIGN 8\nprovider_thread_table DWORD 0544E4154h,1,18,028034h\n");
    for (i, (_, _, flags)) in thread_natives::MEMBERS.iter().enumerate() {
        writeln!(
            text,
            " QWORD OFFSET provider_thread_name{i},OFFSET provider_thread_descriptor{i},0\n DWORD {flags},{}",
            (MASK >> i) & 1
        )?;
    }
    write!(
        text,
        ".data\nALIGN 8\nPUBLIC boom_provider_thread_registry\nboom_provider_thread_registry QWORD 0\nPUBLIC boom_provider_thread_pool\nboom_provider_thread_pool DWORD 0544E504Ch,1,0,0\n QWORD OFFSET provider_thread_table,OFFSET boom_layout{thread},OFFSET boom_runtime_type_map,OFFSET boom_t{thread},OFFSET boom_t{base},OFFSET boom_provider_thread_registry,OFFSET boom_heap_ptr,0\n"
    )?;
    for (op, id) in methods.iter().enumerate() {
        write!(
            text,
            ".code\nPUBLIC boom_m{id}\nboom_m{id} PROC FRAME\n sub rsp,56\n .allocstack 56\n .endprolog\n mov QWORD PTR [rsp+32],rcx\n mov QWORD PTR [rsp+40],rdx\n test rcx,rcx\n jz boom_m{id}_provider_zero\n cmp DWORD PTR [rcx],0\n jne boom_m{id}_provider_zero\n lea rcx,boom_class{thread}\n mov rdx,QWORD PTR [rsp+32]\n call boom_class_ensure32\n test eax,eax\n jnz boom_m{id}_provider_zero\n mov rcx,QWORD PTR [rsp+32]\n mov rdx,QWORD PTR [rsp+40]\n call boom_m{id}_native\n add rsp,56\n ret\nboom_m{id}_provider_zero:\n xor eax,eax\n add rsp,56\n ret\nboom_m{id} ENDP\nPUBLIC boom_m{id}_native\nboom_m{id}_native PROC\n lea r8,boom_provider_thread_pool\n mov r9d,{op}\n jmp boom_provider_thread_service\nboom_m{id}_native ENDP\n"
        )?;
    }
    text.push_str(
        &include_str!("../../native/providers/normal_thread.asm.inc").replace("\r\n", "\n"),
    );
    text.push_str("\nEND\n");
    Ok(text)
}

fn assemble(
    dir: &Path,
    name: &str,
    source: &str,
    catalog: &Catalog,
    class_id: usize,
    methods: Vec<usize>,
) -> Result<Family> {
    let path = dir.join(format!("{name}.asm"));
    let object = path.with_extension("obj");
    files::write_atomic(&path, source.as_bytes())?;
    let run = assembly_cache::assemble(&path, &object, &path.with_extension("log"), None)?;
    let assembly = files::digest_bytes(source.as_bytes());
    ensure!(
        run.success && run.cache.assembly_sha256 == assembly.sha256,
        "Failed to assemble {name} native bindings"
    );
    Ok(Family {
        class_id,
        class_sha256: catalog.nodes[class_id].origin.sha256.clone(),
        methods,
        assembly,
        object: files::digest(&object)?,
    })
}

pub(super) fn build(session: &ReplaySession<'_>, dir: &Path, key: &str) -> Result<FileDigest> {
    let catalog = session.catalog();
    let thread_id = catalog.lookup("bootstrap", THREAD)?;
    let base = catalog.lookup("bootstrap", BASE)?;
    let source = batch_system::source(catalog)?;
    let owners = BTreeSet::from([source.class, thread_id, base]);
    session.visit_classes(&owners, &ClassArchives::default(), |c, _| {
        ensure!(
            c.origin.loader == "bootstrap"
                && c.origin.source_id == "jdk:java.base"
                && c.origin.generated.is_none(),
            "Client native provider requires original java.base"
        );
        Ok(())
    })?;
    let methods = thread_members(&catalog.nodes[thread_id])?;
    let thread = assemble(
        dir,
        "thread",
        &thread_source(thread_id, base, &methods)?,
        catalog,
        thread_id,
        methods,
    )?;
    let module = Symbols::new()?.module(&source.assembly).0;
    let system = assemble(
        dir,
        "system",
        &module,
        catalog,
        source.class,
        source.methods.iter().map(|m| m.method).collect(),
    )?;
    let path = dir.join("natives.json");
    files::write_atomic(
        &path,
        &serde_json::to_vec_pretty(&Providers {
            key: key.into(),
            thread,
            system,
            virtual_base: base,
            linked: false,
            executed: false,
        })?,
    )?;
    files::digest(&path)
}

fn read(path: &Path, digest: &FileDigest) -> Result<Vec<u8>> {
    jdk::plain_chain(path)?;
    ensure!(
        digest.size > 0 && digest.size <= 4 << 20 && fs::metadata(path)?.len() == digest.size,
        "Changed native adapter file size"
    );
    let bytes = fs::read(path)?;
    ensure!(
        &files::digest_bytes(&bytes) == digest,
        "Changed native adapter"
    );
    Ok(bytes)
}

pub(super) fn owner(store: &Store, id: usize, name: &str) -> Result<Header> {
    let shard = store
        .shards
        .iter()
        .find(|s| s.entries.iter().any(|e| e.class_id == id))
        .context("Missing native owner in client IR")?;
    let h = store
        .read_matching::<Header>(shard.id, |i| i == id)?
        .pop()
        .context("Missing provider header")?;
    ensure!(
        h.class_id == id
            && h.name == name
            && h.origin.loader == super::client_bootstrap::service_loader(name)
            && h.origin.source_id == super::client_bootstrap::service_source(name)
            && h.origin.generated.is_none(),
        "Mismatched native owner"
    );
    Ok(h)
}

fn inventory(h: &Header, f: &Family, spec: &[(&str, &str, u16)]) -> Result<()> {
    ensure!(
        h.origin.sha256 == f.class_sha256
            && h.class_id == f.class_id
            && spec.len() == f.methods.len(),
        "Different native owner or method count"
    );
    for (id, (name, desc, flags)) in f.methods.iter().zip(spec) {
        let m = h
            .methods
            .iter()
            .find(|m| m.id == *id)
            .context("Foreign native declaration")?;
        ensure!(
            m.name == *name
                && m.descriptor == *desc
                && m.access == *flags
                && m.code_sha256.is_none(),
            "Mismatched native method"
        );
    }
    Ok(())
}

fn symbols(dir: &Path, name: &str, family: &Family, extra: &[&str]) -> Result<(Names, Names)> {
    let path = dir.join(format!("{name}.asm"));
    read(&path, &family.assembly)?;
    let obj = read(&path.with_extension("obj"), &family.object)?;
    let (defs, refs) = assembly_cache::coff_symbols(&obj)?;
    let mut expected: Names = extra.iter().map(|s| s.to_string()).collect();
    for id in &family.methods {
        ensure!(
            expected.insert(format!("boom_m{id}")) && expected.insert(format!("boom_m{id}_native")),
            "Repeated native method provider"
        );
    }
    ensure!(
        defs == expected
            && refs.contains("boom_class_ensure32")
            && refs.contains(&format!("boom_class{}", family.class_id)),
        "Different {name} COFF interface"
    );
    Ok((defs, refs))
}

pub(super) fn verify(
    store: &Store,
    dir: &Path,
    key: &str,
    digest: &FileDigest,
    link: &mut super::client_graph::LinkInputs,
) -> Result<usize> {
    let missing = link.unresolved();
    let p: Providers = serde_json::from_slice(&read(&dir.join("natives.json"), digest)?)?;
    ensure!(
        p.key == key && !p.linked && !p.executed,
        "Invalid client native provider cache"
    );
    let thread = owner(store, p.thread.class_id, THREAD)?;
    let system = owner(store, p.system.class_id, SYSTEM)?;
    owner(store, p.virtual_base, BASE)?;
    inventory(&thread, &p.thread, &ORDER.map(thread_spec))?;
    inventory(
        &system,
        &p.system,
        &batch_system::SPECS.map(|(name, desc, flags, _)| (name, desc, flags)),
    )?;
    ensure!(
        p.thread.assembly
            == files::digest_bytes(
                thread_source(thread.class_id, p.virtual_base, &p.thread.methods)?.as_bytes()
            ),
        "Changed Thread adapter source"
    );
    let (mut defs, mut refs) = symbols(
        dir,
        "system",
        &p.system,
        &[
            "boom_batch_system_native_pool",
            "boom_batch_system_native_table",
            "boom_batch_system_stream_rows",
            "boom_batch_system_stream_pool",
        ],
    )?;
    ensure!(
        [
            "boom_vm_current_time_millis",
            "boom_vm_nano_time",
            "boom_system_dispatch",
            "boom_system_register",
            "boom_system_arraycopy",
            "boom_system_stream_set"
        ]
        .iter()
        .all(|s| refs.contains(*s)),
        "System runtime imports differ"
    );
    let (thread_defs, thread_refs) = symbols(
        dir,
        "thread",
        &p.thread,
        &[
            "boom_provider_thread_pool",
            "boom_provider_thread_registry",
            "boom_provider_thread_service",
            "boom_provider_thread_bind",
        ],
    )?;
    ensure!(
        defs.is_disjoint(&thread_defs)
            && (0..18).all(|i| thread_refs.contains(&format!("__imp_boom_thread_native_{i}")))
            && [
                "boom_thread_native_bind",
                "boom_thread_native_register",
                "boom_thread_native_dispatch"
            ]
            .iter()
            .all(|s| thread_refs.contains(*s)),
        "Conflicting Thread symbols or missing runtime address cells"
    );
    defs.extend(thread_defs);
    refs.extend(thread_refs);
    let provided = p
        .thread
        .methods
        .iter()
        .chain(&p.system.methods)
        .filter(|id| missing.contains(&format!("boom_m{id}")))
        .count();
    link.object(dir.join("system.obj"), &p.system.object)?;
    link.object(dir.join("thread.obj"), &p.thread.object)?;
    link.extend(defs, refs)?;
    Ok(provided)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn thread_slot_order_and_imports_preserve_the_runtime_contract() -> Result<()> {
        assert_eq!(ORDER.map(|op| op.index()), [255, 4, 5, 17, 2, 15]);
        let mut flags = 0;
        for op in ORDER {
            let (name, desc, access) = thread_spec(op);
            assert_eq!(Operation::resolve(THREAD, name, desc), Some(op));
            assert!(access & 0x108 == 0x108);
            if op != Operation::Register {
                flags |= 1 << op.index();
            }
        }
        assert_eq!(flags, MASK);
        let text = thread_source(18, 29, &[40, 41, 42, 43, 44, 45])?;
        assert_eq!(
            text.matches(" QWORD OFFSET __imp_boom_thread_native_")
                .count(),
            18
        );
        assert!(
            text.contains("OFFSET boom_t18,OFFSET boom_t29,")
                && text.contains(
                    "boom_m42_native PROC\n lea r8,boom_provider_thread_pool\n mov r9d,2\n"
                )
        );
        assert!(thread_source(18, 29, &[40, 41, 42, 43, 44, 44]).is_err());
        assert!(thread_source(18, 29, &[40]).is_err());
        Ok(())
    }
    #[test]
    fn provider_artifact_must_match_recorded_bytes() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("thread.obj");
        fs::write(&path, b"original")?;
        let expected = files::digest(&path)?;
        assert_eq!(read(&path, &expected)?, b"original");
        fs::write(&path, b"replaced")?;
        assert!(read(&path, &expected).is_err());
        Ok(())
    }
}
