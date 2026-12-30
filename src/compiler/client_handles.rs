//! Bind the normal method forms of MethodHandleNatives to the client's
//! paged declaration table. Resolution publishes a Java ResolvedMethodName,
//! not a pointer disguised as an oop. Field and intrinsic entries stay separate.
use super::{
    batch_catalog::{Catalog, Header},
    batch_class_bootstrap::Method,
    batch_compile::{Symbols, write_unit},
    batch_frames, batch_metadata,
    client_bootstrap::native_declaration,
    client_graph::{self, LinkInputs},
    client_metadata::{self, Group},
    client_methods,
    client_process::java,
    client_reflection::{Spec, member, offset, words},
    original_replay::ReplaySession,
    symbolic::JavaType,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    path::Path,
};

pub(super) const GROUP: &str = "method-handles";
const OWNER: &str = "java/lang/invoke/MethodHandleNatives";
const MEMBER: &str = "java/lang/invoke/MemberName";
const METHOD_TYPE: &str = "java/lang/invoke/MethodType";
const RESOLVED: &str = "java/lang/invoke/ResolvedMethodName";
const LONG: &str = "java/lang/Long";
const STRING: &str = "java/lang/String";
const THROWABLE: &str = "java/lang/Throwable";
const ERRORS: [&str; 5] = [
    "java/lang/NullPointerException",
    "java/lang/InternalError",
    "java/lang/NoSuchMethodError",
    "java/lang/IllegalAccessError",
    "java/lang/IncompatibleClassChangeError",
];
pub(super) const SUPPORT: [&str; 11] = [
    MEMBER,
    METHOD_TYPE,
    RESOLVED,
    LONG,
    STRING,
    THROWABLE,
    ERRORS[0],
    ERRORS[1],
    ERRORS[2],
    ERRORS[3],
    ERRORS[4],
];
pub(super) const SPECS: [Spec; 3] = [
    (OWNER, "registerNatives", "()V", 0x10a, 0),
    (
        OWNER,
        "resolve",
        "(Ljava/lang/invoke/MemberName;Ljava/lang/Class;IZ)Ljava/lang/invoke/MemberName;",
        0x108,
        1,
    ),
    (
        OWNER,
        "getMemberVMInfo",
        "(Ljava/lang/invoke/MemberName;)Ljava/lang/Object;",
        0x108,
        2,
    ),
];
const POOL: &str = "boom_mhn_bindings_pool";
const SERVICE: &str = "boom_mhn_bindings_service";
const EXTERNAL: [&str; 2] = ["boom_client_resolve_method", "boom_client_member_info"];
const HOLDERS: &str = "boom_client_handle_classes";
const SELECTORS: &str = "boom_client_handle_selectors";
const SENSITIVE: u32 = 1 << 30;

pub(super) fn declarations(c: &Catalog) -> Result<Vec<Method>> {
    SPECS
        .iter()
        .map(|&spec| native_declaration(c, 0x20, spec))
        .collect()
}

fn publish(methods: &[Method]) -> Result<String> {
    // The publisher verifies the normal native frames and all cells before
    // making any route visible. Unimplemented natives have no exported entry.
    let mut asm = String::from(
        "EXTERN AcquireSRWLockShared:PROC\nEXTERN ReleaseSRWLockShared:PROC\nEXTERN AcquireSRWLockExclusive:PROC\nEXTERN ReleaseSRWLockExclusive:PROC\n",
    );
    let n = EXTERNAL.len();
    writeln!(asm, "MHRG_NATIVE_COUNT EQU {n}\n.const")?;
    let mut rows = String::new();
    for (m, handler) in methods.iter().skip(1).zip(EXTERNAL) {
        let id = m.method;
        for (kind, key) in [("name", &m.name), ("desc", &m.descriptor)] {
            ensure!(
                key.is_ascii() && !key.contains('\''),
                "Invalid native symbol"
            );
            writeln!(asm, "mhn_{kind}_{id} BYTE '{key}',0")?;
        }
        writeln!(
            rows,
            " DWORD {id},{},{},1\n QWORD OFFSET boom_m{id}_native,OFFSET {handler},OFFSET boom_trace_method{id}\n QWORD OFFSET mhn_name_{id},OFFSET mhn_desc_{id}\n DWORD {},{}",
            m.class_id,
            m.operation,
            m.name.len(),
            m.descriptor.len()
        )?;
    }
    for table in ["input", "expected"] {
        writeln!(
            asm,
            "ALIGN 8\nboom_mhn_bindings_{table}_rows LABEL BYTE\n{rows}"
        )?;
    }
    writeln!(asm,".data\nALIGN 8\nboom_mhn_bindings_cells QWORD {} DUP(0)
PUBLIC {POOL}
{POOL} DWORD 04752484Dh,1,128,0
 QWORD 0,OFFSET boom_mhn_bindings_input_rows,OFFSET boom_mhn_bindings_expected_rows,OFFSET boom_mhn_bindings_cells
 DWORD {n},{n}
 QWORD OFFSET boom_trace_pool
 DWORD 3,64
 QWORD 7 DUP(0)",n*3)?;
    for line in include_str!("../../native/providers/method_handle_bindings.asm.inc").lines() {
        if !line.starts_with("PUBLIC ") {
            writeln!(
                asm,
                "{}",
                line.replace("boom_mhn_validate_bindings", "mhn_validate_bindings")
            )?;
        }
    }
    for m in methods {
        asm.push_str(&batch_frames::native_adapter(
            m.method,
            m.class_id,
            POOL,
            SERVICE,
            m.operation,
        ));
    }
    Ok(asm)
}

// Class rows carry a loader-qualified package and validated nest host.
// The selector is local to this linked image. Direct calls use -2 and
// interface dispatch uses a slot relative to the declaring interface.
fn tables(c: &Catalog, sensitive: &BTreeSet<(usize, usize)>) -> Result<(Vec<u32>, Vec<u32>)> {
    ensure!(
        c.methods > 0 && c.methods < SENSITIVE as usize,
        "Invalid method index domain"
    );
    let mut classes = Vec::with_capacity(c.nodes.len() * 8);
    let mut selectors = vec![u32::MAX; c.methods];
    let mut virtuals = Vec::new();
    let mut packages = BTreeMap::new();
    let mut loaders = BTreeMap::new();
    for node in &c.nodes {
        let key = &node.key;
        let pkg = key.name.rsplit_once('/').map_or("", |p| p.0);
        let next = packages.len() as u32;
        let package = *packages.entry((&key.loader, pkg)).or_insert(next);
        let next = loaders.len() as u32;
        let loader = *loaders.entry(&key.loader).or_insert(next);
        let first = node.method_ids.first().copied().unwrap_or(0);
        ensure!(
            node.methods.len() == node.method_ids.len()
                && node
                    .method_ids
                    .iter()
                    .copied()
                    .eq(first..first + node.methods.len())
                && first + node.methods.len() <= c.methods
                && classes.len() == node.id * 8,
            "Invalid declaration slots"
        );
        let host = c.nest_host(node.id);
        classes.extend([
            node.superclass.map_or(u32::MAX, |i| i as u32),
            u32::from(node.access),
            package,
            if host == node.id && node.nest_host.is_some() {
                u32::MAX
            } else {
                host as u32
            },
            first as u32,
            u32::try_from(node.methods.len())?,
            u32::from(!node.interfaces.is_empty()),
            loader,
        ]);
        for (slot, m) in node.methods.iter().enumerate() {
            if matches!(m.name.as_str(), "<init>" | "<clinit>") {
                continue;
            }
            let uid = first + slot;
            let sensitive = sensitive.contains(&(node.id, slot))
                && node.origin.source_id.starts_with("jdk:")
                && matches!(node.origin.loader.as_str(), "bootstrap" | "platform")
                && node.origin.generated.is_none();
            let mut bits = if sensitive { SENSITIVE } else { 0 };
            if node.access & 0x200 != 0 {
                bits |= slot as u32;
            } else if m.access & 0x1a == 0 && node.access & 0x10 == 0 {
                virtuals.push((&key.loader, &key.name, &m.name, &m.descriptor, uid));
            }
            selectors[uid] = bits;
        }
    }
    virtuals.sort_unstable();
    for (index, (_, _, _, _, uid)) in virtuals.into_iter().enumerate() {
        selectors[uid] |= index as u32;
    }
    Ok((classes, selectors))
}

fn kernel(
    session: &ReplaySession<'_>,
    types: &batch_metadata::Summary,
    methods: &[Method],
) -> Result<String> {
    let c = session.catalog();
    let array = |d: &str| {
        session
            .universe()
            .array_id(c, "bootstrap", &JavaType::field(d)?)
    };
    let mn = java(c, MEMBER)?;
    let mt = java(c, METHOD_TYPE)?;
    let resolved = java(c, RESOLVED)?;
    let string = java(c, STRING)?;
    let long = java(c, LONG)?;
    let mut text = publish(methods)?;
    writeln!(text, ".const\nALIGN 8\nmhn_errors LABEL QWORD")?;
    for name in ERRORS {
        let (id, init) = member(c, name, "<init>", "()V", 1)?;
        writeln!(
            text,
            " QWORD OFFSET boom_class{id},OFFSET boom_layout{id},OFFSET boom_m{init}"
        )?;
    }
    let mut code = include_str!("../../native/kernels/client_handles.asm.inc").to_owned();
    for (tag, id) in [
        ("CLASSES", c.nodes.len()),
        ("METHODS", c.methods),
        ("CAPACITY", types.type_capacity),
        ("PAGE_SHIFT", client_methods::SHIFT),
        ("PAGE_MASK", client_methods::PAGE - 1),
        ("LONG", long),
        ("RESOLVED", resolved),
        ("MEMBER", mn),
        ("TYPE", mt),
        ("STRING", string),
        ("THROWABLE", java(c, THROWABLE)?),
        ("OBJECT_ARRAY", array("[Ljava/lang/Object;")?),
        ("CLASS_ARRAY", array("[Ljava/lang/Class;")?),
        ("BYTE_ARRAY", array("[B")?),
        ("CLASS", offset(session, mn, "clazz", "Ljava/lang/Class;")?),
        ("NAME", offset(session, mn, "name", "Ljava/lang/String;")?),
        (
            "SIGNATURE",
            offset(session, mn, "type", "Ljava/lang/Object;")?,
        ),
        (
            "TOKEN",
            offset(
                session,
                mn,
                "method",
                "Ljava/lang/invoke/ResolvedMethodName;",
            )?,
        ),
        ("FLAGS", offset(session, mn, "flags", "I")?),
        ("RETURN", offset(session, mt, "rtype", "Ljava/lang/Class;")?),
        (
            "PARAMS",
            offset(session, mt, "ptypes", "[Ljava/lang/Class;")?,
        ),
        ("VALUE", offset(session, string, "value", "[B")?),
        ("CODER", offset(session, string, "coder", "B")?),
        ("LONG_VALUE", offset(session, long, "value", "J")?),
        ("HANDLE", java(c, "java/lang/invoke/MethodHandle")?),
        ("VAR_HANDLE", java(c, "java/lang/invoke/VarHandle")?),
    ] {
        code = code.replace(&format!("@{tag}@"), &id.to_string());
    }
    ensure!(!code.contains('@'), "Unbound method handle field");
    text.push_str(&code);
    Ok(text)
}

pub(super) fn build(
    session: &ReplaySession<'_>,
    root: &Path,
    types: &batch_metadata::Summary,
    sensitive: &BTreeSet<(usize, usize)>,
    methods: &[Method],
) -> Result<Group> {
    let dir = root.join(GROUP);
    fs::create_dir(&dir)?;
    let symbols = Symbols::new()?;
    let mut units = vec![write_unit(
        &symbols,
        &dir.join("0000.asm"),
        0,
        &kernel(session, types, methods)?,
        false,
    )?];
    let (holders, selectors) = tables(session.catalog(), sensitive)?;
    for (key, values) in [(HOLDERS, holders), (SELECTORS, selectors)] {
        let mut text = String::new();
        words(&mut text, key, &values)?;
        let id = units.len();
        units.push(write_unit(
            &symbols,
            &dir.join(format!("{id:04}.asm")),
            id,
            &text,
            false,
        )?);
    }
    let mut data = Vec::new();
    for m in methods {
        serde_json::to_writer(&mut data, m)?;
        data.push(b'\n');
    }
    let index = client_graph::archive_file(&dir.join("index.zip"), "methods.jsonl", &data)?;
    client_metadata::assemble(&dir, index, units)
}

pub(super) fn verify(
    link: &LinkInputs,
    defs: &BTreeSet<String>,
    refs: &BTreeSet<String>,
    owners: &BTreeMap<&str, Header>,
    array: usize,
    units: usize,
) -> Result<()> {
    let mut exports = BTreeSet::from(
        [
            POOL,
            SERVICE,
            HOLDERS,
            SELECTORS,
            "boom_mhn_bindings_register",
            "boom_mhn_unsupported",
            "boom_client_handle_roots",
            EXTERNAL[0],
            EXTERNAL[1],
        ]
        .map(str::to_owned),
    );
    let mut imports = BTreeSet::from([
        format!("boom_t{array}"),
        format!("boom_t{}", owners[THROWABLE].class_id),
        format!("boom_class{}", owners[OWNER].class_id),
        "boom_trace_pool".into(),
        "boom_heap_ptr".into(),
        "boom_java_class_pool".into(),
        "boom_runtime_type_map".into(),
    ]);
    for (_, name, desc, access, _) in SPECS {
        let m = owners[OWNER]
            .methods
            .iter()
            .find(|m| m.name == name && m.descriptor == desc && m.access == access)
            .context("No method handle declaration")?;
        exports.insert(format!("boom_m{}", m.id));
        exports.insert(format!("boom_m{}_native", m.id));
        imports.insert(format!("boom_trace_method{}", m.id));
    }
    for name in ERRORS.into_iter().chain([LONG, RESOLVED]) {
        let owner = &owners[name];
        imports.insert(format!("boom_class{}", owner.class_id));
        imports.insert(format!("boom_layout{}", owner.class_id));
        if ERRORS.contains(&name) {
            let m = owner
                .methods
                .iter()
                .find(|m| m.name == "<init>" && m.descriptor == "()V" && m.access == 1)
                .context("No method handle exception constructor")?;
            ensure!(
                link.defines(&format!("boom_m{}_body", m.id)),
                "Missing method handle exception body"
            );
            imports.insert(format!("boom_m{}", m.id));
        }
    }
    ensure!(
        imports.iter().all(|n| link.defines(n)),
        "Missing method handle data"
    );
    imports.extend(
        [
            HOLDERS,
            SELECTORS,
            "boom_client_method_pages",
            "boom_trace_enter",
            "boom_trace_leave",
            "boom_class_ensure32",
            "boom_heap_contains",
            "boom_runtime_row",
            "boom_java_class_typeid",
            "boom_java_class_load",
            "boom_object_new",
            "boom_exception_set32",
            "boom_typed_multi_new",
            "AcquireSRWLockShared",
            "ReleaseSRWLockShared",
            "AcquireSRWLockExclusive",
            "ReleaseSRWLockExclusive",
        ]
        .map(str::to_owned),
    );
    ensure!(
        units == 3 && *defs == exports && *refs == imports,
        "Different method handle service symbols"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Vec<Method> {
        SPECS
            .iter()
            .enumerate()
            .map(|(i, &(_, name, desc, access, operation))| Method {
                method: i + 20,
                class_id: 14,
                class_sha256: "a".repeat(64),
                name: name.to_owned(),
                descriptor: desc.to_owned(),
                access,
                operation,
                assembly_unit: 0,
            })
            .collect()
    }

    #[test]
    fn registration_only_publishes_bound_operations() -> Result<()> {
        let text = publish(&sample())?;
        assert!(text.contains("MHRG_NATIVE_COUNT EQU 2"));
        let magic = text
            .lines()
            .find_map(|l| l.strip_prefix(" cmp DWORD PTR [rcx],"))
            .expect("binding pool validation");
        assert!(text.contains(&format!("{POOL} DWORD {magic},1,128,0")));
        for (id, handler) in [21, 22].into_iter().zip(EXTERNAL) {
            let route =
                format!("OFFSET boom_m{id}_native,OFFSET {handler},OFFSET boom_trace_method{id}");
            assert_eq!(text.matches(&route).count(), 2);
        }
        assert!(!text.contains("OFFSET boom_m20_native,"));
        assert!(!text.contains("objectFieldOffset"));
        Ok(())
    }

    #[test]
    #[cfg(windows)]
    fn assembled_service_has_native_frames_and_shared_method_pages() -> Result<()> {
        let mut asm = publish(&sample())?;
        asm.push_str(".const\nALIGN 8\nmhn_errors LABEL QWORD\n");
        for i in 0..ERRORS.len() {
            writeln!(
                asm,
                " QWORD OFFSET boom_class{i},OFFSET boom_layout{i},OFFSET boom_m{i}"
            )?;
        }
        let code = include_str!("../../native/kernels/client_handles.asm.inc");
        asm.push_str(&regex::Regex::new("@[A-Z_]+@")?.replace_all(code, "32"));
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("service.asm");
        let unit = write_unit(&Symbols::new()?, &path, 0, &asm, true)?;
        ensure!(
            unit.object.is_some(),
            "{}",
            fs::read_to_string(path.with_extension("assembler.log"))?
        );
        let (defs, refs) =
            crate::assembly_cache::coff_symbols(&fs::read(path.with_extension("obj"))?)?;
        for i in [20, 21, 22] {
            assert!(
                defs.contains(&format!("boom_m{i}_native"))
                    && refs.contains(&format!("boom_trace_method{i}"))
            );
        }
        for i in 0..ERRORS.len() {
            assert!(
                refs.contains(&format!("boom_m{i}")) && refs.contains(&format!("boom_layout{i}"))
            );
        }
        assert!(defs.contains("boom_client_handle_roots") && defs.contains(SERVICE));
        assert!(
            refs.contains("boom_client_method_pages")
                && refs.contains(SELECTORS)
                && refs.contains(HOLDERS)
        );
        Ok(())
    }
}
