//! Bind MethodHandleNatives to the client's paged method and field tables.
//! Methods use ResolvedMethodName tokens. Fields use the declaring Class
//! mirror and the checked offset encoding shared with typed Unsafe.
use super::{
    batch_catalog::{Catalog, Header},
    batch_class_bootstrap::Method,
    batch_compile::{Symbols, write_unit},
    batch_frames, batch_metadata,
    batch_types::Universe,
    client_bootstrap::native_declaration,
    client_fields,
    client_graph::{self, LinkInputs},
    client_metadata::{AssemblyPass, Group},
    client_methods,
    client_process::java,
    client_reflection::{Spec, member, offset, words},
    client_services::{self, LOADERS},
    original_replay::ReplaySession,
    symbolic::JavaType,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
};

pub(super) const GROUP: &str = "method-handles";
const OWNER: &str = "java/lang/invoke/MethodHandleNatives";
const MEMBER: &str = "java/lang/invoke/MemberName";
const METHOD_TYPE: &str = "java/lang/invoke/MethodType";
const RESOLVED: &str = "java/lang/invoke/ResolvedMethodName";
const LONG: &str = "java/lang/Long";
const STRING: &str = "java/lang/String";
const THROWABLE: &str = "java/lang/Throwable";
const ERRORS: [&str; 6] = [
    "java/lang/NullPointerException",
    "java/lang/InternalError",
    "java/lang/NoSuchMethodError",
    "java/lang/IllegalAccessError",
    "java/lang/IncompatibleClassChangeError",
    "java/lang/NoSuchFieldError",
];
pub(super) const SUPPORT: [&str; 13] = [
    HANDLE,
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
    ERRORS[5],
];
pub(super) const SPECS: [Spec; 7] = [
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
    (
        OWNER,
        "objectFieldOffset",
        "(Ljava/lang/invoke/MemberName;)J",
        0x108,
        3,
    ),
    (
        OWNER,
        "staticFieldOffset",
        "(Ljava/lang/invoke/MemberName;)J",
        0x108,
        4,
    ),
    (
        OWNER,
        "staticFieldBase",
        "(Ljava/lang/invoke/MemberName;)Ljava/lang/Object;",
        0x108,
        5,
    ),
    (
        OWNER,
        "init",
        "(Ljava/lang/invoke/MemberName;Ljava/lang/Object;)V",
        0x108,
        6,
    ),
];
const POOL: &str = "boom_mhn_bindings_pool";
const SERVICE: &str = "boom_mhn_bindings_service";
const EXTERNAL: [&str; SPECS.len() - 1] = [
    "boom_client_resolve_method",
    "boom_client_member_info",
    "boom_client_object_field_offset",
    "boom_client_static_field_offset",
    "boom_client_static_field_base",
    "boom_client_member_init",
];
pub(super) const HOLDERS: &str = "boom_client_handle_classes";
const SELECTORS: &str = "boom_client_handle_selectors";
const SENSITIVE: u32 = 1 << 30;
// Separate from method slots and the unavailable <clinit> sentinel.
const CONSTRUCTOR: u32 = 1 << 31;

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
    ensure!(
        methods.len() == n + 1
            && methods
                .iter()
                .zip(SPECS)
                .all(|(m, (_, name, desc, access, op))| m.name == name
                    && m.descriptor == desc
                    && m.access == access
                    && m.operation == op),
        "Invalid handle registration order"
    );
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
        asm.push_str(&batch_frames::client_native_adapter(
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
    for node in &c.nodes {
        let key = &node.key;
        let pkg = key.name.rsplit_once('/').map_or("", |p| p.0);
        let next = packages.len() as u32;
        let package = *packages.entry((&key.loader, pkg)).or_insert(next);
        let loader = client_services::slot(&key.loader).context("Unknown method handle loader")?;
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
            let uid = first + slot;
            if m.name == "<init>" {
                ensure!(
                    m.access & 0x508 == 0 && m.descriptor.ends_with(")V"),
                    "Invalid constructor declaration"
                );
                selectors[uid] = CONSTRUCTOR;
                continue;
            }
            if m.name == "<clinit>" {
                continue;
            }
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

const HANDLE: &str = "java/lang/invoke/MethodHandle";
const ENTRY_POINT: &str = "jdk/internal/foreign/abi/NativeEntryPoint";
const ERASED: &str = "([Ljava/lang/Object;)Ljava/lang/Object;";
const LINKERS: [(u32, &str, u16); 5] = [
    (1, "linkToVirtual", 0x188),
    (2, "linkToStatic", 0x188),
    (3, "linkToSpecial", 0x188),
    (4, "linkToInterface", 0x188),
    (6, "invokeBasic", 0x190),
];

// A descriptor is shared across loaders only if each name resolves to the
// same nominal ID. Use the IR catalog's package ownership and delegation
// rules. Hidden classes and omitted types have no name-based binding.
fn loader_masks(
    c: &Catalog,
    u: &Universe,
    capacity: usize,
    omitted: impl Iterator<Item = usize>,
) -> Result<Vec<u8>> {
    let first_primitive = u.primitive_start();
    ensure!(
        capacity == first_primitive + batch_metadata::PRIMITIVES.len()
            && capacity <= 0x100000
            && LOADERS.len() <= 8,
        "Invalid loader mask domain"
    );
    let all = ((1u16 << LOADERS.len()) - 1) as u8;
    let mut masks = vec![0u8; capacity];
    masks[first_primitive..].fill(all);
    let mut absent = vec![false; first_primitive];
    for id in omitted {
        ensure!(
            id < first_primitive && !absent[id],
            "Invalid omitted loader type"
        );
        absent[id] = true;
    }
    for node in &c.nodes {
        if absent[node.id]
            || node.origin.generated.is_some()
            || node.access & 0x8000 != 0
            || node.hierarchy_error.is_some()
        {
            continue;
        }
        for (i, loader) in LOADERS.iter().enumerate() {
            if c.find(loader, &node.key.name) == Some(node.id) {
                masks[node.id] |= 1 << i;
            }
        }
    }
    ensure!(
        absent
            .get(c.nodes.len()..u.first_array)
            .is_some_and(|gap| gap.iter().all(|&v| v)),
        "Unmasked reserved type"
    );
    // Array identity follows the leaf class at every rank. Primitive
    // arrays, primitive arguments and void results impose no constraint.
    for (i, a) in u.arrays.iter().enumerate() {
        ensure!(a.id == u.first_array + i, "Reordered loader array types");
        if absent[a.id] {
            continue;
        }
        let JavaType::Array { element, .. } = JavaType::field(&a.descriptor)? else {
            anyhow::bail!("Expected an array in loader table");
        };
        masks[a.id] = if let JavaType::Object(name) = element.as_ref() {
            c.find(&a.defining_loader, name)
                .filter(|&id| c.nodes[id].key.loader == a.defining_loader)
                .map_or(0, |id| masks[id])
        } else {
            ensure!(
                a.defining_loader == "bootstrap",
                "Invalid primitive array owner"
            );
            all
        };
    }
    Ok(masks)
}

fn emit_loader_masks(text: &mut String, masks: &[u8]) -> Result<()> {
    text.push_str(".const\nmh_loader_masks LABEL BYTE\n");
    for run in masks.chunk_by(|a, b| a == b) {
        writeln!(text, " BYTE {} DUP({})", run.len(), run[0])?;
    }
    Ok(())
}

// The ordinal space and both identities are local to this executable.
// Exclude unresolved hierarchies, including arrays whose component is absent.
fn signature_pool(
    text: &mut String,
    capacity: usize,
    omitted: impl Iterator<Item = usize>,
    [object, member, entry]: [usize; 3],
    declarations: &[usize; 5],
) -> Result<()> {
    let start = capacity
        .checked_sub(batch_metadata::PRIMITIVES.len())
        .context("Missing primitive types")?;
    ensure!(
        batch_metadata::PRIMITIVES == ["Z", "B", "C", "S", "I", "J", "F", "D", "V"]
            && capacity <= 0x100000,
        "Different signature primitive order"
    );
    let mut present = vec![1u8; start];
    for id in omitted {
        ensure!(
            id < start && present[id] == 1,
            "Invalid omitted signature type"
        );
        present[id] = 0;
    }
    ensure!(
        [object, member, entry]
            .into_iter()
            .all(|id| present.get(id) == Some(&1))
            && object != member
            && object != entry
            && member != entry,
        "Invalid signature reference types"
    );
    text.push_str(".const\nmh_type_sorts LABEL BYTE\n");
    for run in present.chunk_by(|a, b| a == b) {
        writeln!(text, " BYTE {} DUP({})", run.len(), run[0])?;
    }
    let primitive = (start..capacity)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    writeln!(
        text,
        " BYTE 2,3,4,5,6,7,8,9,10\nALIGN 8\nmh_signature_pool DWORD 043505342h,1,128,{capacity}
 QWORD OFFSET mh_signature_pool,OFFSET boom_java_class_pool,OFFSET mh_type_sorts
 DWORD {capacity},255,{object},{member},{entry}
 DWORD {primitive}
 QWORD 4 DUP(0)"
    )?;
    let mut names = String::new();
    for ((kind, name, _), &uid) in LINKERS.into_iter().zip(declarations) {
        let flags = if kind == 6 { 0x07011110u32 } else { 0x06011118 };
        writeln!(text, "mh_link_name{kind} BYTE '{name}'")?;
        writeln!(
            names,
            " DWORD {kind},{flags},{},{uid}\n QWORD OFFSET mh_link_name{kind}",
            name.len()
        )?;
    }
    writeln!(text, "ALIGN 8\nmh_link_names LABEL BYTE\n{names} DWORD 0")?;
    for part in [
        include_str!("../../native/kernels/mhn_basic_signature.asm.inc"),
        include_str!("../../native/kernels/mhn_invoke_basic_signature.asm.inc"),
        include_str!("../../native/kernels/client_handle_keys.asm.inc"),
    ] {
        for line in part.lines().filter(|line| !line.starts_with("PUBLIC ")) {
            writeln!(text, "{line}")?;
        }
    }
    Ok(())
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
    let reflected = java(c, "java/lang/reflect/Method")?;
    let method_field = |name, desc| offset(session, reflected, name, desc);
    let field = java(c, client_fields::OWNER)?;
    let field_offset = |name, desc| offset(session, field, name, desc);
    let constructor = java(c, "java/lang/reflect/Constructor")?;
    let ctor_field = |name, desc| offset(session, constructor, name, desc);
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
    let mut decls = [0usize; 5];
    for ((_, name, access), id) in LINKERS.into_iter().zip(&mut decls) {
        *id = member(c, HANDLE, name, ERASED, access)?.1;
    }
    let omitted = types
        .omitted_classes
        .iter()
        .chain(&types.omitted_arrays)
        .copied();
    let masks = loader_masks(c, session.universe(), types.type_capacity, omitted.clone())?;
    emit_loader_masks(&mut text, &masks)?;
    signature_pool(
        &mut text,
        types.type_capacity,
        omitted,
        [java(c, "java/lang/Object")?, mn, java(c, ENTRY_POINT)?],
        &decls,
    )?;
    text.push_str(include_str!(
        "../../native/kernels/client_handle_fields.asm.inc"
    ));
    let mut code = include_str!("../../native/kernels/client_handles.asm.inc").to_owned();
    for (tag, id) in [
        ("LOADER_COUNT", LOADERS.len()),
        ("CLASSES", c.nodes.len()),
        ("METHODS", c.methods),
        ("CAPACITY", types.type_capacity),
        (
            "VOID",
            batch_metadata::descriptor_id(c, session.universe(), "bootstrap", "V")?,
        ),
        ("PAGE_SHIFT", client_methods::SHIFT),
        ("PAGE_MASK", client_methods::PAGE - 1),
        ("LONG", long),
        ("RESOLVED", resolved),
        ("MEMBER", mn),
        ("TYPE", mt),
        ("REFLECT_FIELD", field),
        ("FIELD_OWNER", field_offset("clazz", "Ljava/lang/Class;")?),
        ("FIELD_TYPE", field_offset("type", "Ljava/lang/Class;")?),
        ("FIELD_NAME", field_offset("name", "Ljava/lang/String;")?),
        ("FIELD_SLOT", field_offset("slot", "I")?),
        ("FIELD_MODS", field_offset("modifiers", "I")?),
        ("FIELD_TRUSTED", field_offset("trustedFinal", "Z")?),
        ("FIELD_COUNT", c.nodes.iter().map(|n| n.fields.len()).sum()),
        ("REFLECT_CTOR", constructor),
        ("CTOR_CLASS", ctor_field("clazz", "Ljava/lang/Class;")?),
        ("CTOR_SLOT", ctor_field("slot", "I")?),
        ("CTOR_MODS", ctor_field("modifiers", "I")?),
        (
            "CTOR_PARAMS",
            ctor_field("parameterTypes", "[Ljava/lang/Class;")?,
        ),
        ("REFLECT_METHOD", reflected),
        ("REFLECT_CLASS", method_field("clazz", "Ljava/lang/Class;")?),
        ("REFLECT_SLOT", method_field("slot", "I")?),
        ("REFLECT_MODS", method_field("modifiers", "I")?),
        ("REFLECT_NAME", method_field("name", "Ljava/lang/String;")?),
        (
            "REFLECT_RETURN",
            method_field("returnType", "Ljava/lang/Class;")?,
        ),
        (
            "REFLECT_PARAMS",
            method_field("parameterTypes", "[Ljava/lang/Class;")?,
        ),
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
        ("HANDLE", java(c, HANDLE)?),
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
    assembly: &mut AssemblyPass<'_>,
    types: &batch_metadata::Summary,
    sensitive: &BTreeSet<(usize, usize)>,
    methods: &[Method],
) -> Result<Group> {
    let root = assembly.root;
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
    assembly.assemble(&dir, index, units)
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
            "boom_mhn_basic_signature",
            "boom_mhn_basic_signature_invoke_basic",
        ]
        .map(str::to_owned),
    );
    exports.extend(EXTERNAL.map(str::to_owned));
    for (_, name, access) in LINKERS {
        ensure!(
            owners[HANDLE].methods.iter().any(|m| m.name == name
                && m.descriptor == ERASED
                && m.access == access
                && m.code_sha256.is_none()),
            "Different signature-polymorphic declaration"
        );
    }
    let mut imports = BTreeSet::from([
        format!("boom_t{array}"),
        format!("boom_t{}", owners[THROWABLE].class_id),
        format!("boom_class{}", owners[OWNER].class_id),
        "boom_trace_pool".into(),
        "boom_java_check_deep_stack".into(),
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
            "boom_client_ctor_ranges",
            "boom_client_ctor_rows",
            "boom_client_ctor_data",
            "boom_java_unsafe_field_pool",
            client_fields::INDEX,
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
    fn loader_constraints_follow_nominal_lookup_for_classes_and_arrays() -> Result<()> {
        fn header(id: usize, name: &str, parent: &str, loader: &str) -> Header {
            Header {
                schema: 1,
                class_id: id,
                origin: crate::bytecode::ClassOrigin {
                    loader: loader.into(),
                    binary_name: name.replace('/', "."),
                    source_id: "fixture".into(),
                    jar_entry: format!("{name}.class"),
                    java_class_major: 65,
                    sha256: "a".repeat(64),
                    generated: None,
                },
                name: name.into(),
                access: 1,
                superclass: parent.into(),
                interfaces: vec![],
                fields: vec![],
                nest_host: None,
                nest_members: None,
                methods: vec![],
                diagnostic: None,
                constants: Default::default(),
            }
        }
        let [boot, platform, app] = LOADERS;
        let mut catalog = Catalog::new(vec![
            header(0, "java/lang/Object", "", boot),
            header(1, "a/Local", "java/lang/Object", app),
            header(2, "p/Shared", "java/lang/Object", platform),
            header(3, "p/Shared", "java/lang/Object", app),
            header(4, "a/Missing", "a/NoParent", app),
        ])?;
        catalog
            .type_mentions
            .push((app.into(), "[[Lp/Shared;".into()));
        let u = Universe::new(&catalog)?;
        let capacity = u.primitive_start() + batch_metadata::PRIMITIVES.len();
        let masks = loader_masks(&catalog, &u, capacity, [4].into_iter())?;
        let client = Universe::with_form_slots(&catalog, catalog.nodes.len())?;
        let cap = client.primitive_start() + batch_metadata::PRIMITIVES.len();
        let reserved = catalog.nodes.len()..client.first_array;
        let gaps = loader_masks(
            &catalog,
            &client,
            cap,
            std::iter::once(4).chain(reserved.clone()),
        )?;
        assert!(gaps[reserved].iter().all(|&v| v == 0));
        assert_eq!(&gaps[client.first_array..], &masks[u.first_array..]);
        assert!(loader_masks(&catalog, &client, cap, [4].into_iter()).is_err());
        assert_eq!(&masks[..5], &[7, 4, 6, 0, 0]);
        assert_eq!(&masks[capacity - 9..], &[7; 9]);
        let array = |name: &str| {
            u.array_id(&catalog, app, &JavaType::field(name).unwrap())
                .unwrap()
        };
        for (name, bits) in [
            ("[I", 7),
            ("[La/Local;", 4),
            ("[Lp/Shared;", 6),
            ("[[Lp/Shared;", 6),
            ("[La/Missing;", 0),
        ] {
            assert_eq!(masks[array(name)], bits);
        }
        let duplicate = u
            .arrays
            .iter()
            .find(|a| a.descriptor == "[Lp/Shared;" && a.defining_loader == app)
            .unwrap();
        assert_eq!(masks[duplicate.id], 0);
        let skip = array("[[Lp/Shared;");
        assert_eq!(
            loader_masks(&catalog, &u, capacity, [skip].into_iter())?[skip],
            0
        );
        for bad in [vec![4, 4], vec![capacity - 1], vec![capacity]] {
            assert!(loader_masks(&catalog, &u, capacity, bad.into_iter()).is_err());
        }
        Ok(())
    }

    #[test]
    fn signature_keys_preserve_source_ids_and_omit_unavailable_types() -> Result<()> {
        let mut text = String::new();
        let ids = [47, 48, 49, 50, 46];
        signature_pool(&mut text, 17, [2, 3, 7].into_iter(), [0, 1, 5], &ids)?;
        assert!(text.contains(" BYTE 2 DUP(1)\n BYTE 2 DUP(0)\n BYTE 3 DUP(1)\n BYTE 1 DUP(0)"));
        assert!(text.contains(" DWORD 8,9,10,11,12,13,14,15,16\n"));
        for ((kind, name, _), uid) in LINKERS.into_iter().zip(ids) {
            assert!(text.contains(&format!("mh_link_name{kind} BYTE '{name}'")));
            assert!(text.contains(&format!(",{uid}\n QWORD OFFSET mh_link_name{kind}")));
        }
        assert!(!text.contains("linkToNative"));
        for bad in [0, 1, 5, 8, 17] {
            assert!(
                signature_pool(&mut String::new(), 17, [bad].into_iter(), [0, 1, 5], &ids).is_err()
            );
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn assembled_loader_check_requires_both_loaders_for_every_type() -> Result<()> {
        use std::os::windows::process::CommandExt;
        let source = include_str!("../../native/kernels/client_handles.asm.inc");
        let start = source
            .find("mh_loader_match PROC")
            .context("Missing loader check")?;
        let end = "mh_loader_match ENDP";
        let routine = source[start..]
            .split_once(end)
            .context("Unterminated loader check")?
            .0;
        let mut asm = String::new();
        emit_loader_masks(&mut asm, &[7, 6, 4, 0])?;
        writeln!(
            asm,
            ".code\n{}{end}",
            routine
                .replace("@LOADER_COUNT@", "3")
                .replace("@CAPACITY@", "4")
        )?;
        asm.push_str(
            ".data\nkey_data DWORD 279 DUP(0)\n.code\nboom_check_loaders PROC\n sub rsp,40\n",
        );
        // Result or field, argument count, final argument, caller, holder, expected.
        let cases = [
            (0, 0, 0, 2, 0, 1),
            (1, 0, 0, 0, 2, 0),
            (2, 0, 0, 1, 2, 0),
            (0, 1, 1, 2, 1, 1),
            (0, 1, 2, 2, 1, 0),
            (0, 255, 0, 0, 2, 1),
            (0, 255, 1, 0, 2, 0),
            (3, 0, 0, 0, 1, 0),
            (0, 1, 4, 0, 2, 0),
            (4, 0, 0, 2, 1, 0),
            (0, 256, 0, 0, 2, 0),
            (0, 0, 0, 3, 1, 0),
            (0, 0, 0, 1, 3, 0),
        ];
        for (i, (result, count, last, caller, holder, expected)) in cases.into_iter().enumerate() {
            writeln!(
                asm,
                " mov DWORD PTR [key_data],{result}\n mov DWORD PTR [key_data+4],{count}"
            )?;
            if (1..=255).contains(&count) {
                writeln!(
                    asm,
                    " mov DWORD PTR [key_data+{}],{last}",
                    96 + 4 * (count - 1)
                )?;
            }
            writeln!(
                asm,
                " mov ecx,{caller}\n mov edx,{holder}\n lea r8,key_data\n call mh_loader_match\n cmp eax,{expected}\n mov eax,{}\n jne finish_check",
                i + 1
            )?;
            if (1..=255).contains(&count) {
                writeln!(asm, " mov DWORD PTR [key_data+{}],0", 96 + 4 * (count - 1))?;
            }
        }
        asm.push_str(" xor eax,eax\nfinish_check:\n add rsp,40\n ret\nboom_check_loaders ENDP\n");
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("loaders.asm");
        let unit = write_unit(&Symbols::new()?, &path, 0, &asm, true)?;
        ensure!(
            unit.object.is_some(),
            "{}",
            fs::read_to_string(path.with_extension("assembler.log"))?
        );
        let link = crate::tools::msvc_command("link.exe")?
            .creation_flags(0x08000000)
            .current_dir(dir.path())
            .env_remove("LINK")
            .env_remove("_LINK_")
            .args([
                "/NOLOGO",
                "/NODEFAULTLIB",
                "/MACHINE:X64",
                "/SUBSYSTEM:CONSOLE",
                "/ENTRY:boom_check_loaders",
                "/OUT:loaders.exe",
                "loaders.obj",
            ])
            .output()?;
        ensure!(
            link.status.success(),
            "{}",
            String::from_utf8_lossy(&link.stdout)
        );
        let check = std::process::Command::new(dir.path().join("loaders.exe"))
            .creation_flags(0x08000000)
            .output()?;
        assert_eq!(
            check.status.code(),
            Some(0),
            "loader constraint case failed"
        );
        Ok(())
    }

    #[test]
    fn registration_refuses_missing_or_misordered_fields() {
        let mut methods = sample();
        methods.swap(3, 4);
        assert!(publish(&methods).is_err());
        methods.swap(3, 4);
        methods.pop();
        assert!(publish(&methods).is_err());
    }

    #[test]
    fn registration_only_publishes_bound_operations() -> Result<()> {
        let text = publish(&sample())?;
        assert!(text.contains("MHRG_NATIVE_COUNT EQU 6"));
        assert!(text.contains("mhn_name_26 BYTE 'init',0"));
        assert!(
            text.contains(
                "mhn_desc_26 BYTE '(Ljava/lang/invoke/MemberName;Ljava/lang/Object;)V',0"
            )
        );
        let magic = text
            .lines()
            .find_map(|l| l.strip_prefix(" cmp DWORD PTR [rcx],"))
            .expect("binding pool validation");
        assert!(text.contains(&format!("{POOL} DWORD {magic},1,128,0")));
        for (id, handler) in (21..=26).zip(EXTERNAL) {
            let route =
                format!("OFFSET boom_m{id}_native,OFFSET {handler},OFFSET boom_trace_method{id}");
            assert_eq!(text.matches(&route).count(), 2);
        }
        assert!(!text.contains("OFFSET boom_m20_native,"));
        assert!(text.contains("objectFieldOffset"));
        assert!(!text.contains("getMembers"));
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
        emit_loader_masks(&mut asm, &[7; 128])?;
        signature_pool(
            &mut asm,
            128,
            std::iter::empty(),
            [2, 3, 4],
            &[11, 12, 13, 14, 15],
        )?;
        asm.push_str(include_str!(
            "../../native/kernels/client_handle_fields.asm.inc"
        ));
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
        for i in 20..=26 {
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
        for symbol in EXTERNAL {
            assert!(defs.contains(symbol), "missing native handler {symbol}");
        }
        assert!(
            refs.contains("boom_java_check_deep_stack")
                && refs.contains("boom_client_method_pages")
                && refs.contains("boom_client_ctor_ranges")
                && refs.contains("boom_client_ctor_rows")
                && refs.contains("boom_client_ctor_data")
                && refs.contains(SELECTORS)
                && refs.contains(HOLDERS)
                && refs.contains("boom_java_unsafe_field_pool")
                && refs.contains(client_fields::INDEX)
        );
        Ok(())
    }
}
