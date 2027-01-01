//! Bind the nonmoving client heap and no-archive startup profile to exact
//! java.base declarations. Java class initialization remains in the graph.
use super::{
    batch_catalog::Catalog,
    batch_class_bootstrap::{Method, native_adapter},
    batch_compile::{Symbols, write_unit},
    cds, client_graph,
    client_metadata::{AssemblyPass, Group},
    scoped_memory,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

pub(super) const GROUP: &str = "client-intrinsics";
const KERNEL: &str = include_str!("../../native/kernels/client_intrinsics.asm.inc");
const OBJECT: &str = "java/lang/Object";
const SYSTEM: &str = "java/lang/System";
const PREVIEW: &str = "jdk/internal/misc/PreviewFeatures";
type Spec = (&'static str, &'static str, &'static str, u16, u32);

pub(super) fn specs() -> impl Iterator<Item = Spec> {
    cds::Operation::NO_ARCHIVE
        .into_iter()
        .map(|op| {
            (
                cds::OWNER,
                op.name(),
                op.descriptor(),
                op.access(),
                op.code(),
            )
        })
        .chain([
            (scoped_memory::OWNER, "registerNatives", "()V", 0x10a, 0),
            (OBJECT, "hashCode", "()I", 0x101, 0),
            (PREVIEW, "isPreviewEnabled", "()Z", 0x10a, 0),
            (
                SYSTEM,
                "identityHashCode",
                "(Ljava/lang/Object;)I",
                0x109,
                1,
            ),
        ])
}

fn adapter(owner: &str, method: usize, class: usize, operation: u32) -> Result<String> {
    let (pool, service) = match owner {
        cds::OWNER if operation == cds::Operation::InitializeFromArchive.code() => {
            ("boom_java_cds_profile", "boom_client_cds_init")
        }
        cds::OWNER if (1..=4).contains(&operation) => ("boom_java_cds_profile", "boom_cds_service"),
        scoped_memory::OWNER if operation == 0 => (
            "boom_provider_scoped_memory_pool",
            "boom_provider_scoped_memory_service",
        ),
        PREVIEW if operation == 0 => (
            "boom_preview_features_pool",
            "boom_preview_features_service",
        ),
        SYSTEM if operation == 1 => ("boom_runtime_type_map", "boom_client_identity"),
        // An instance call checks its receiver. Unlike invokestatic, it
        // must not force initialization of the owner here.
        OBJECT if operation == 0 => {
            return Ok(format!(
                ".code\nboom_m{method} PROC\n jmp boom_m{method}_native\nboom_m{method} ENDP\nboom_m{method}_native PROC\n lea r8,boom_runtime_type_map\n xor r9d,r9d\n jmp boom_client_identity\nboom_m{method}_native ENDP\n"
            ));
        }
        _ => anyhow::bail!("Invalid client native operation {owner}/{operation}"),
    };
    Ok(native_adapter(method, class, pool, service, operation))
}

pub(super) fn build(catalog: &Catalog, assembly: &mut AssemblyPass<'_>) -> Result<Group> {
    let root = assembly.root;
    let mut body = String::from(KERNEL);
    // The client profile does not enable preview class files. Only the JDK
    // initializer may copy this immutable VM option to PreviewFeatures.ENABLED.
    body.push_str("\n.const\nALIGN 8\nPUBLIC boom_preview_features_pool\nboom_preview_features_pool DWORD 050525657h,1,16,0\n");
    body.push_str(include_str!(
        "../../native/providers/preview_features.asm.inc"
    ));
    body.push('\n');
    // Register the actual DLL target. closeScope0 itself has no implementation
    // until all threads can participate in the foreign-memory handshake.
    body.push_str("\nEXTERN __imp_boom_scoped_close_unavailable:QWORD\n.data\nALIGN 8\nPUBLIC boom_provider_scoped_memory_pool\nboom_provider_scoped_memory_pool DWORD 0504E4353h,1,0,1\n QWORD 0,0\n");
    body.push_str(include_str!("../../native/providers/scoped_memory.asm.inc"));
    body.push('\n');
    let mut methods = Vec::new();
    for (owner, name, descriptor, access, operation) in specs() {
        let class_id = catalog.lookup("bootstrap", owner)?;
        let node = &catalog.nodes[class_id];
        ensure!(
            node.origin.source_id == "jdk:java.base"
                && node.origin.generated.is_none()
                && node.access & 0x601 == 1,
            "Invalid client intrinsic class {owner}"
        );
        if owner == scoped_memory::OWNER {
            ensure!(
                node.access == 0x21
                    && node
                        .methods
                        .iter()
                        .filter(|m| m.access & 0x100 != 0)
                        .count()
                        == 2
                    && node.methods.iter().any(|m| m.name == "closeScope0"
                        && m.descriptor == "(Ljdk/internal/foreign/MemorySessionImpl;)Z"
                        && m.access == 0x100),
                "Changed ScopedMemoryAccess native inventory"
            );
        }
        let i = node
            .methods
            .iter()
            .position(|m| m.name == name && m.descriptor == descriptor)
            .with_context(|| format!("Missing client intrinsic {owner}.{name}"))?;
        ensure!(
            node.methods[i].access == access,
            "Changed client intrinsic {owner}.{name}"
        );
        let method = node.method_ids[i];
        body.push_str(&adapter(owner, method, class_id, operation)?);
        serde_json::to_writer(
            &mut methods,
            &Method {
                method,
                class_id,
                class_sha256: node.origin.sha256.clone(),
                name: name.into(),
                descriptor: descriptor.into(),
                access,
                operation,
                assembly_unit: 0,
            },
        )?;
        methods.push(b'\n');
    }
    let dir = root.join(GROUP);
    fs::create_dir(&dir)?;
    let unit = write_unit(&Symbols::new()?, &dir.join("0000.asm"), 0, &body, false)?;
    let index = client_graph::archive_file(&dir.join("index.zip"), "methods.jsonl", &methods)?;
    assembly.assemble(&dir, index, vec![unit])
}

pub(super) fn verify_symbols(
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    owners: &BTreeMap<String, usize>,
) -> Result<()> {
    let expected = BTreeSet::from([
        "boom_java_class_pool".into(),
        "boom_java_class_typeid".into(),
        "boom_class_ensure32".into(),
        "boom_cds_service".into(),
        "boom_runtime_type_map".into(),
        "boom_runtime_type".into(),
        "boom_identity_hash".into(),
        "boom_scoped_native_register".into(),
        "__imp_boom_scoped_close_unavailable".into(),
        format!("boom_class{}", owners[scoped_memory::OWNER]),
        format!("boom_class{}", owners[cds::OWNER]),
        format!("boom_class{}", owners[SYSTEM]),
        format!("boom_class{}", owners[PREVIEW]),
    ]);
    ensure!(
        refs == &expected
            && [
                "boom_java_cds_profile",
                "boom_client_cds_init",
                "boom_provider_scoped_memory_pool",
                "boom_provider_scoped_memory_service",
                "boom_client_identity",
                "boom_preview_features_pool",
                "boom_preview_features_service"
            ]
            .iter()
            .all(|s| defs.contains(*s))
            && defs.len() == 7 + 2 * specs().count(),
        "Invalid client intrinsic imports or exports"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_cds_only_binds_the_non_dumping_profile() -> Result<()> {
        let mut ops = BTreeSet::new();
        for (_, name, desc, access, op) in specs().filter(|s| s.0 == cds::OWNER) {
            assert!(ops.insert(op));
            assert_eq!(access, if (1..=3).contains(&op) { 0x10a } else { 0x109 });
            assert_eq!(
                cds::Operation::resolve(cds::OWNER, name, desc)
                    .unwrap()
                    .code(),
                op
            );
            let body = adapter(cds::OWNER, 90, 8, op)?;
            assert!(body.contains("call boom_class_ensure32"));
            assert_eq!(body.contains("jmp boom_client_cds_init"), op == 0);
            assert_eq!(body.contains("jmp boom_cds_service"), op != 0);
        }
        assert_eq!(ops, BTreeSet::from([0, 1, 2, 3, 4]));
        assert!(adapter(cds::OWNER, 90, 8, 5).is_err());
        Ok(())
    }

    #[test]
    fn only_the_vm_option_query_is_native() -> Result<()> {
        assert_eq!(
            specs().filter(|s| s.0 == PREVIEW).collect::<Vec<_>>(),
            [(PREVIEW, "isPreviewEnabled", "()Z", 0x10a, 0)]
        );
        let body = adapter(PREVIEW, 17, 5, 0)?;
        assert!(body.contains("call boom_class_ensure32"));
        assert!(body.contains("lea r8,boom_preview_features_pool"));
        assert!(body.contains("jmp boom_preview_features_service"));
        assert!(adapter(PREVIEW, 17, 5, 1).is_err());
        Ok(())
    }

    #[test]
    fn scoped_memory_only_binds_registration() -> Result<()> {
        let entries: Vec<_> = specs().filter(|s| s.0 == scoped_memory::OWNER).collect();
        assert_eq!(
            entries,
            [(scoped_memory::OWNER, "registerNatives", "()V", 0x10a, 0)]
        );
        assert!(
            adapter(scoped_memory::OWNER, 22, 4, 0)?
                .contains("jmp boom_provider_scoped_memory_service")
        );
        assert!(adapter(scoped_memory::OWNER, 23, 4, 1).is_err());
        Ok(())
    }

    #[test]
    fn instance_hash_and_static_identity_keep_separate_entry_contracts() -> Result<()> {
        let instance = adapter(OBJECT, 10, 1, 0)?;
        let system = adapter(SYSTEM, 11, 2, 1)?;
        assert!(instance.contains("xor r9d,r9d") && !instance.contains("boom_class_ensure32"));
        assert!(system.contains("mov r9d,1") && system.contains("call boom_class_ensure32"));
        for asm in [instance, system] {
            assert!(asm.contains("jmp boom_client_identity"));
        }
        assert!(adapter(OBJECT, 10, 1, 1).is_err());
        assert!(adapter(SYSTEM, 11, 2, 0).is_err());
        Ok(())
    }
}
